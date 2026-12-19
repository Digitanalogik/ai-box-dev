"""Tier-1 tests for the live series driver: schedule, cache reset, validity rules and report."""
import contextlib
import copy
import io
import json
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest import mock

from benchmark import fixtures
from tools import bench_series as series

RESULTS = Path(__file__).resolve().parent.parent / "docs" / "results"


def recorded_cell():
    """A live Hermes S1 whose first call was cold, with the output limit raised to today's value."""
    host, card = (json.loads((RESULTS / f"hc-q4-hermes-s1-01{suffix}.json").read_text()) for suffix in ("-host", ""))
    host["limits"] = dict(budget_tokens=200_000, max_calls=32, timeout_s=600)
    for row in host["requests"]:
        row["req"]["max_tokens"] = 32_000
    return dict(run_id="t-r1-hermes-s1a", round=1, harness="hermes", scenario="S1", commit="c", images={"x": 1},
                reset=dict(seconds=20.0), host=host, card=card,
                memory=[dict(harness="hermes", samples=9, in_use_peak=100 * 2**20, oom_kill=0)],
                facts=dict(output_sha256="a" * 64, tools={"terminal": 2}))


class ScheduleTests(unittest.TestCase):
    def test_positions_and_neighbours_are_balanced(self):
        for n in range(2, 10):
            rows, times = series.williams(n), 1 + n % 2
            positions = Counter((i, x) for row in rows for i, x in enumerate(row))
            pairs = Counter(pair for row in rows for pair in zip(row, row[1:]))
            self.assertEqual((set(positions.values()), set(pairs.values())), ({times}, {times}))
            self.assertEqual((len(positions), len(pairs)), (n * n, n * (n - 1)))

    def test_every_harness_runs_every_scenario_once_per_round_within_the_relay_limits(self):
        rows = series.schedule(series.ROSTER, fixtures.ALL_SCENARIO_IDS, 3)
        self.assertEqual((len(rows), set(Counter(rows).values())), (120, {1}))
        self.assertEqual(set(series.ROSTER), set(series.spike.RELAY_HARNESSES))
        self.assertTrue(all(len(f"bench123-r16-{h}-{s}a") <= 40 for _, h, s in rows))
        self.assertEqual({json.dumps(series.LIMITS[s]) for s in fixtures.SCENARIO_IDS}, {json.dumps(series.STANDARD)})


class ResetTests(unittest.TestCase):
    def reset(self, states, loads):
        """Run one reset against recorded /health states and load counters. Returns (result, requested models)."""
        asked = []
        with (mock.patch.object(series, "loaded", side_effect=states),
              mock.patch.object(series.spike, "_fleet", side_effect=[{"loads_total": n} for n in loads]),
              mock.patch.object(series, "_chat", side_effect=lambda model, *_: asked.append(model))):
            try:
                return series.reset_cache("key"), asked
            except series.Stop as exc:
                return str(exc), asked

    def test_swap_reloads_the_model_exactly_once(self):
        other, model = {"qwen38": "resident"}, {"qwen4": "resident"}
        result, asked = self.reset([model, other, model], [4.0, 5.0])
        self.assertEqual((result["loads_total"], asked), (5.0, ["qwen38", "qwen4"]))
        self.assertIn("not loaded exactly once", self.reset([model, other, model], [4.0, 4.0])[0])

    def test_another_model_in_memory_is_never_evicted(self):
        result, asked = self.reset([{"swift-qwen4-df2": "resident"}], [])
        self.assertIn("GPU is in use: swift-qwen4-df2", result)
        self.assertEqual(asked, [])

    def test_a_model_that_stays_resident_stops_the_series(self):
        both = {"qwen4": "resident", "qwen38": "resident"}
        self.assertIn("expected only qwen38", self.reset([{"qwen4": "resident"}, both], [4.0])[0])

    def test_unreadable_health_stops_the_series(self):
        for page in (None, b"", b"{}", b"[]"):
            with mock.patch.object(series.spike, "_radiance", return_value=page), self.assertRaises(series.Stop):
                series.loaded("key")


class VerdictTests(unittest.TestCase):
    def judged(self, change):
        cell = recorded_cell()
        change(cell)
        return series.judge(cell)

    def test_recorded_live_task_passes(self):
        self.assertEqual(series.judge(recorded_cell()), ("passed", []))

    def test_platform_problems_invalidate_the_attempt(self):
        def claims(cell):
            return cell["card"]["claims"]
        for expected, change in (
                ("empty cache", lambda c: c["host"]["requests"][0].update(cached=2048)),
                ("empty cache", lambda c: c["host"]["requests"][0].update(cached=None)),
                ("request settings", lambda c: c["host"]["requests"][1]["req"].update(max_tokens=2048)),
                ("request settings", lambda c: c["host"]["requests"][1]["req"].update(reasoning_effort="low")),
                ("limits differ", lambda c: c["host"]["limits"].update(budget_tokens=2_000_000)),
                ("counters", lambda c: c["host"]["provider"]["delta"].update(prompt_tokens_total=1.0)),
                ("reloaded", lambda c: c["host"]["provider"]["delta"].update(loads_total=1.0)),
                ("sensor", lambda c: claims(c)["sensor_counts"]["S1"].update(dropped=1)),
                ("isolation", lambda c: claims(c)["execution_host"].update(nic_devices=["eth0"])),
                ("fixture version", lambda c: c["card"]["records"][0].update(scenario_manifest_sha256="0" * 64)),
                ("session: guest closed", lambda c: c["host"].update(matched=False, error="guest closed"))):
            with self.subTest(expected=expected):
                status, reasons = self.judged(change)
                self.assertEqual(status, "invalid")
                self.assertIn(expected, "; ".join(reasons))

    def test_agent_outcomes_stay_in_the_results(self):
        self.assertEqual(self.judged(lambda c: c["card"]["records"][0].update(
            independent_tests_passed=False, export_decision="HOLD"))[0], "failed")
        status, notes = self.judged(lambda c: c["card"]["claims"]["phases"]["S1"].update(harness_exited=1e6))
        self.assertEqual((status, notes), ("failed", ["time limit"]))

        def stopped(calls):
            return lambda cell: cell["host"].update(
                matched=False, error="ValueError: invalid task, repeated request or call limit",
                requests=(cell["host"]["requests"] * 6)[:calls])
        self.assertEqual(self.judged(stopped(32)), ("limit", ["call limit"]))
        self.assertEqual(self.judged(stopped(5))[0], "invalid")  # below the limit it is a relay fault


class SeriesTests(unittest.TestCase):
    """The loop with git, VMs, model service and sessions replaced."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root, self.tags, self.launched, self.ran = Path(tmp.name), b"benchmark-v1.0.0\n", [], []

    def run_series(self, outcomes, *options):
        """outcomes: one change to the recorded cell per expected session. Returns main()'s exit status."""
        def sh(*cmd, **_kw):
            return {"status": b"", "rev-parse": b"c\n", "tag": self.tags}[cmd[1]]

        def session(_vm, run_id, _harness, _scenario):
            self.ran.append(run_id)
            cell = recorded_cell()
            outcomes.pop(0)(cell)
            return {k: cell[k] for k in ("host", "card", "memory", "facts")}
        with (mock.patch.multiple(series, ROOT=self.root, _sh=sh, run_cell=session, discard=mock.DEFAULT,
                                  launch=lambda _t, vm, _h: self.launched.append(vm) or {"x": 1},
                                  reset_cache=lambda _key: dict(seconds=1.0)),
              mock.patch.dict("os.environ", AIZEN_API_KEY="sk-test-not-real"),
              contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO())):
            return series.main(["run", "--series", "t", "--template", "x", "--rounds", "1", "--harnesses", "hermes",
                                "--scenarios", "S1", *options])

    def test_invalid_attempt_is_kept_and_repeated_then_the_series_resumes(self):
        def warm(cell):
            cell["host"]["requests"][0]["cached"] = 2048
        self.assertEqual(self.run_series([warm, lambda _c: None]), 0)
        self.assertEqual(self.ran, ["t-r1-hermes-s1a", "t-r1-hermes-s1b"])
        self.assertEqual(len(self.launched), 1)
        self.assertEqual(self.run_series([]), 0)  # nothing left to run
        out = series.report(self.root / "out" / "bench" / "t")
        self.assertEqual((out["problems"], len(out["invalid"])), ([], 1))

    def test_aborted_session_gets_a_new_vm_and_an_interrupt_stops(self):
        def abort(error):
            return lambda cell: cell["host"].update(matched=False, error=error)
        self.assertEqual(self.run_series([abort("EOFError: short request"), abort("KeyboardInterrupt: ")]), 2)
        self.assertEqual((len(self.ran), len(self.launched)), (2, 2))
        self.assertEqual(self.run_series([lambda _c: None]), 0)
        self.assertEqual(self.ran[-1], "t-r1-hermes-s1c")

    def test_measured_series_needs_a_release_tag(self):
        for self.tags in (b"", b"benchmark-v1.0.0-rc.1\n", b"v1.0.0\n"):
            self.assertEqual(self.run_series([]), 2)
        self.assertEqual(self.run_series([lambda _c: None], "--pilot"), 0)
        self.tags = b"benchmark-v1.0.0\n"
        self.assertEqual(self.run_series([]), 2)  # a pilot cannot continue as the measured series


class ReportTests(unittest.TestCase):
    def report(self, cells, rounds=1):
        with tempfile.TemporaryDirectory() as tmp:
            plan = dict(series="t", commit="c", harnesses=["hermes"], scenarios=["S1"], rounds=rounds)
            Path(tmp, "plan.json").write_text(json.dumps(plan))
            for cell in cells:
                cell.setdefault("status", None)
                if cell["status"] is None:
                    cell["status"], cell["reasons"] = series.judge(cell)
                Path(tmp, cell["run_id"] + ".json").write_text(json.dumps(cell))
            return series.report(Path(tmp))

    def test_figures_come_from_valid_attempts_and_exclusions_stay_visible(self):
        good, bad = recorded_cell(), recorded_cell()
        bad["run_id"], good["run_id"] = "t-r1-hermes-s1a", "t-r1-hermes-s1b"
        bad["host"]["requests"][0]["cached"] = 2048
        out = self.report([bad, good])
        self.assertEqual(out["problems"], [])
        self.assertEqual((out["attempts"], len(out["invalid"])), (2, 1))
        row = out["by_scenario"]["hermes S1"]
        self.assertEqual((row["passed"], row["tests_passed"], row["runs"]), (1, 1, 1))
        held = recorded_cell()
        held["card"]["records"][0].update(export_decision="HOLD", trust_verdict="NOISY_BENIGN")
        row = self.report([held])["by_scenario"]["hermes S1"]
        self.assertEqual((row["passed"], row["tests_passed"], row["runs"]), (0, 1, 1))
        prompt = sum(r["tokens"][0] for r in good["host"]["requests"])
        self.assertEqual(row["prompt"]["median"], prompt)
        self.assertEqual(row["uncached"]["median"], prompt - sum(r["cached"] for r in good["host"]["requests"]))
        self.assertEqual(row["memory_mib"]["max"], 100.0)

    def test_edited_status_missing_rounds_and_mixed_images_are_reported(self):
        cell = recorded_cell()
        cell.update(status="failed", reasons=["tests failed"])
        other = copy.deepcopy(recorded_cell())
        other.update(run_id="t-r2-hermes-s1a", round=2, images={"x": 2})
        text = "; ".join(self.report([cell, other], rounds=3)["problems"])
        for expected in ("stored status differs", "another commit or image set", "missing: round 3"):
            self.assertIn(expected, text)


if __name__ == "__main__":
    unittest.main()
