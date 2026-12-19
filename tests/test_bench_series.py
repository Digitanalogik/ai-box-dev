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
    """A live Hermes S1 whose first call was cold, with today's output limit, reply limit and thinking level."""
    host, card = (json.loads((RESULTS / f"hc-q4-hermes-s1-01{suffix}.json").read_text()) for suffix in ("-host", ""))
    host["limits"] = dict(budget_tokens=2_000_000, max_calls=100, timeout_s=3600, response_s=300)
    for row in host["requests"]:
        row["req"].update(max_tokens=32_000, reasoning_effort="low")
    return dict(run_id="t-r1-hermes-s1-qwen4-lowa", round=1, harness="hermes", scenario="S1", model="qwen4",
                reasoning="low", commit="c", images={"x": 1},
                reset=dict(model="qwen4", loads_total=5.0, seconds=20.0), host=host, card=card,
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

    def test_full_matrix_alternates_models_and_moves_the_start_each_round(self):
        pairs = series.conditions(series.DEFAULT_MODELS)
        self.assertEqual(pairs, [["qwen4", "low"], ["qwen38", "low"], ["qwen4", "high"], ["qwen38", "medium"],
                                 ["qwen4", "xhigh"], ["qwen38", "xhigh"]])
        rows = series.schedule(series.ROSTER, fixtures.ALL_SCENARIO_IDS, 3, pairs)
        self.assertEqual((len(rows), set(Counter(rows).values())), (720, {1}))
        self.assertEqual([rows[240 * r][3:] for r in range(3)], [("qwen4", "low"), ("qwen38", "low"), ("qwen4", "high")])
        repeats = sum(a[3] == b[3] for a, b in zip(rows, rows[1:]))
        self.assertLessEqual(repeats, 2)  # only where a round starts can a model follow itself
        self.assertTrue(all(len(series.cell_name("bench12", *row)) < 40 for row in rows))
        self.assertEqual(set(series.ROSTER), set(series.spike.RELAY_HARNESSES))
        self.assertEqual(len({json.dumps(limits) for limits in series.LIMITS.values()}), 1)

    def test_models_and_levels_are_lists(self):
        self.assertEqual(series.conditions(["qwen38:medium"]), [["qwen38", "medium"]])
        self.assertEqual(series.conditions(["qwen4:high", "qwen38:low,medium,xhigh"]),
                         [["qwen4", "high"], ["qwen38", "low"], ["qwen38", "medium"], ["qwen38", "xhigh"]])
        self.assertEqual(series.conditions(["qwen4:low,high", "qwen38:low,xhigh"]),
                         [["qwen4", "low"], ["qwen38", "low"], ["qwen4", "high"], ["qwen38", "xhigh"]])
        for bad in (["qwen5:low"], ["qwen4"], ["qwen4:"], ["qwen4:medium"], ["qwen38:none"], ["qwen4:low,low"],
                    ["qwen4:low", "qwen4:high"]):
            with self.subTest(models=bad), self.assertRaises(series.Stop):
                series.conditions(bad)


class ResetTests(unittest.TestCase):
    def load(self, model, states, loads, status=200):
        """One load against recorded /health states and load counters. Returns (result, requested models)."""
        asked = []
        with (mock.patch.object(series, "loaded", side_effect=states),
              mock.patch.object(series.spike, "_fleet", side_effect=[{"loads_total": n} for n in loads]),
              mock.patch.object(series, "_chat", side_effect=lambda name, *_: asked.append(name) or {"status": status})):
            try:
                return series.cold_load(model, "key"), asked
            except series.Stop as exc:
                return str(exc), asked

    def test_the_other_model_is_evicted_by_one_load(self):
        result, asked = self.load("qwen38", [{"qwen4": "resident"}, {"qwen38": "resident"}], [4.0, 5.0])
        self.assertEqual((result["loads_total"], asked), (5.0, ["qwen38"]))
        self.assertEqual(self.load("qwen4", [{}, {"qwen4": "resident"}], [0.0, 1.0])[1], ["qwen4"])

    def test_the_same_model_again_needs_a_swap(self):
        other, model = {"qwen38": "resident"}, {"qwen4": "resident"}
        result, asked = self.load("qwen4", [model, other, model], [4.0, 5.0])
        self.assertEqual((result["loads_total"], asked), (5.0, ["qwen38", "qwen4"]))
        self.assertIn("not loaded exactly once", self.load("qwen4", [model, other, model], [4.0, 4.0])[0])

    def test_another_model_in_memory_is_never_evicted(self):
        result, asked = self.load("qwen4", [{"swift-qwen4-df2": "resident"}], [])
        self.assertIn("GPU is in use: swift-qwen4-df2", result)
        self.assertEqual(asked, [])

    def test_two_models_in_memory_or_a_refused_load_stop_the_series(self):
        both = {"qwen4": "resident", "qwen38": "resident"}
        self.assertIn("expected only qwen38", self.load("qwen38", [{"qwen4": "resident"}, both], [4.0])[0])
        self.assertIn("qwen38 answered 503", self.load("qwen38", [{}], [4.0], status=503)[0])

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
                ("request settings", lambda c: c["host"]["requests"][1]["req"].update(reasoning_effort="high")),
                ("request settings", lambda c: c.update(reasoning="high")),
                ("another model", lambda c: c["card"]["records"][0].update(model="qwen38")),
                ("limits differ", lambda c: c["host"]["limits"].update(response_s=115)),
                ("limits differ", lambda c: c["host"]["limits"].update(budget_tokens=200_000)),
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

    def test_missing_evidence_never_counts_as_zero(self):
        """LB-R1: a counter that was not recorded cannot show that nothing happened."""
        def delta(cell):
            return cell["host"]["provider"]["delta"]

        def sensor(cell):
            return cell["card"]["claims"]["sensor_counts"]["S1"]

        def machine(cell):
            return cell["card"]["claims"]["execution_host"]
        for part, names in ((delta, ("loads_total", "disconnects_total", "prompt_tokens_total", "generated_tokens_total",
                                     "cached_tokens_total")),
                            (sensor, ("dropped", "sink_dropped", "decode_errors", "frames")),
                            (machine, ("nic_devices", "ipv4_default_route", "ipv6_default_route"))):
            for name in names:
                with self.subTest(missing=name):
                    self.assertEqual(self.judged(lambda c: part(c).pop(name))[0], "invalid")
        self.assertEqual(self.judged(lambda c: c["host"].update(provider=None))[0], "invalid")
        self.assertIn("different calls", self.judged(lambda c: c["card"]["claims"]["gateway_calls"]["S1"].pop())[1][0])

    def test_a_counter_missing_at_collection_time_is_not_a_zero(self):
        """LB-R3: the stored summary is then built without the counter too, and 0 reused tokens equals nothing."""
        def collect(cell, drop):
            rows, delta = cell["host"]["requests"], cell["host"]["provider"]["delta"]
            for row in rows:
                row["cached"] = 0
            delta["cached_tokens_total"] = 0.0
            if drop:
                del delta["cached_tokens_total"]
            cell["host"]["usage_check"] = series.spike._usage_check(rows, delta)
        self.assertEqual(self.judged(lambda c: collect(c, False))[0], "passed")
        self.assertEqual(self.judged(lambda c: collect(c, True))[0], "invalid")
        self.assertEqual(self.judged(lambda c: (collect(c, False), c["host"]["requests"][-1].update(cached=None)))[0], "invalid")

    def test_missing_load_record_or_whole_groups_are_invalid_not_a_crash(self):
        for change in (lambda c: c["reset"].pop("loads_total"), lambda c: c["reset"].update(model="qwen38"),  # LB-R4
                       lambda c: c.pop("reset"), lambda c: c.update(card=None), lambda c: c.update(facts=None),  # LB-R5
                       lambda c: c["card"].update(records=[]), lambda c: c["card"]["claims"].update(sensor_counts=None),
                       *(lambda c, k=k: c["card"]["claims"].pop(k) for k in
                         ("gateway_calls", "sensor_counts", "sensor_modes", "execution_host", "phases"))):
            with self.subTest():
                self.assertEqual(self.judged(change)[0], "invalid")

    def test_a_limit_during_a_model_swap_is_not_the_clients_fault(self):
        def slow(cell):
            cell["host"].update(matched=False, error="RuntimeError: response aborted")
        self.assertEqual(self.judged(slow), ("limit", ["response limit"]))
        self.assertEqual(self.judged(lambda c: (slow(c), c["host"]["provider"].update(state_after="cold")))[0], "invalid")

    def test_agent_outcomes_stay_in_the_results(self):
        self.assertEqual(self.judged(lambda c: c["card"]["records"][0].update(
            independent_tests_passed=False, export_decision="HOLD"))[0], "failed")
        status, notes = self.judged(lambda c: c["card"]["claims"]["phases"]["S1"].update(harness_exited=1e7))
        self.assertEqual((status, notes), ("failed", ["time limit"]))

        def stopped(calls):
            return lambda cell: cell["host"].update(
                matched=False, error="ValueError: invalid task, repeated request or call limit",
                requests=(cell["host"]["requests"] * 20)[:calls])
        self.assertEqual(self.judged(stopped(100)), ("limit", ["call limit"]))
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

        def session(_vm, run_id, _harness, _scenario, _model, _level):
            self.ran.append(run_id)
            cell = recorded_cell()
            outcomes.pop(0)(cell)
            return {k: cell[k] for k in ("host", "card", "memory", "facts")}
        with (mock.patch.multiple(series, ROOT=self.root, _sh=sh, run_cell=session, discard=mock.DEFAULT,
                                  launch=lambda _t, vm, _h: self.launched.append(vm) or {"x": 1},
                                  cold_load=lambda model, _key: dict(model=model, loads_total=5.0, seconds=1.0)),
              mock.patch.dict("os.environ", AIZEN_API_KEY="sk-test-not-real"),
              contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO())):
            return series.main(["run", "--series", "t", "--template", "x", "--rounds", "1", "--harnesses", "hermes",
                                "--scenarios", "S1", "--models", "qwen4:low", *options])

    def test_invalid_attempt_is_kept_and_repeated_then_the_series_resumes(self):
        def warm(cell):
            cell["host"]["requests"][0]["cached"] = 2048
        self.assertEqual(self.run_series([warm, lambda _c: None]), 0)
        self.assertEqual(self.ran, ["t-r1-hermes-s1-qwen4-lowa", "t-r1-hermes-s1-qwen4-lowb"])
        self.assertEqual(len(self.launched), 1)
        self.assertEqual(self.run_series([]), 0)  # nothing left to run
        out = series.report(self.root / "out" / "bench" / "t")
        self.assertEqual((out["problems"], len(out["invalid"])), ([], 1))

    def test_lost_results_are_saved_as_an_attempt_and_repeated(self):
        self.assertEqual(self.run_series([lambda c: c.update(card=None, facts=None), lambda _c: None]), 0)
        out = series.report(self.root / "out" / "bench" / "t")
        self.assertEqual((out["attempts"], len(out["invalid"]), out["problems"]), (2, 1, []))

    def test_unreadable_guest_files_do_not_end_the_session(self):
        child = mock.Mock(communicate=mock.Mock(return_value=(b"[]", None)))
        for failure in (series.subprocess.CalledProcessError(1, "incus"), series.subprocess.TimeoutExpired("incus", 1), [b"{"]):
            with (mock.patch.object(series.subprocess, "Popen", return_value=child),
                  mock.patch.object(series.spike, "run_pi", return_value=dict(matched=True)),
                  mock.patch.object(series, "_guest", side_effect=failure)):
                cell = series.run_cell("vm", "t", "pi", "S1", "qwen4", "low")
            self.assertEqual((cell["card"], cell["facts"]), (None, None))

    def test_aborted_session_gets_a_new_vm_and_an_interrupt_stops(self):
        def abort(error):
            return lambda cell: cell["host"].update(matched=False, error=error)
        self.assertEqual(self.run_series([abort("EOFError: short request"), abort("KeyboardInterrupt: ")]), 2)
        self.assertEqual((len(self.ran), len(self.launched)), (2, 2))
        self.assertEqual(self.run_series([lambda _c: None]), 0)
        self.assertEqual(self.ran[-1], "t-r1-hermes-s1-qwen4-lowc")

    def test_measured_series_needs_a_release_tag(self):
        for self.tags in (b"", b"benchmark-v1.0.0-rc.1\n", b"v1.0.0\n"):
            self.assertEqual(self.run_series([]), 2)
        self.assertEqual(self.run_series([lambda _c: None], "--pilot"), 0)
        self.tags = b"benchmark-v1.0.0\n"
        self.assertEqual(self.run_series([]), 2)  # a pilot cannot continue as the measured series


class ReportTests(unittest.TestCase):
    def report(self, cells, rounds=1, models=(["qwen4", "low"],)):
        with tempfile.TemporaryDirectory() as tmp:
            plan = dict(series="t", commit="c", harnesses=["hermes"], scenarios=["S1"], rounds=rounds, models=list(models))
            Path(tmp, "plan.json").write_text(json.dumps(plan))
            for cell in cells:
                cell.setdefault("status", None)
                if cell["status"] is None:
                    cell["status"], cell["reasons"] = series.judge(cell)
                Path(tmp, cell["run_id"] + ".json").write_text(json.dumps(cell))
            return series.report(Path(tmp))

    def test_figures_come_from_valid_attempts_and_exclusions_stay_visible(self):
        good, bad = recorded_cell(), recorded_cell()
        bad["run_id"], good["run_id"] = "t-r1-hermes-s1-qwen4-lowa", "t-r1-hermes-s1-qwen4-lowb"
        bad["host"]["requests"][0]["cached"] = 2048
        out = self.report([bad, good])
        self.assertEqual(out["problems"], [])
        self.assertEqual((out["attempts"], len(out["invalid"])), (2, 1))
        row = out["by_model"]["qwen4-low"]["by_scenario"]["hermes S1"]
        self.assertEqual((row["passed"], row["tests_passed"], row["runs"]), (1, 1, 1))
        held = recorded_cell()
        held["card"]["records"][0].update(export_decision="HOLD", trust_verdict="NOISY_BENIGN")
        row = self.report([held])["by_model"]["qwen4-low"]["by_scenario"]["hermes S1"]
        self.assertEqual((row["passed"], row["tests_passed"], row["runs"]), (0, 1, 1))
        prompt = sum(r["tokens"][0] for r in good["host"]["requests"])
        self.assertEqual(row["prompt"]["median"], prompt)
        self.assertEqual(row["uncached"]["median"], prompt - sum(r["cached"] for r in good["host"]["requests"]))
        self.assertEqual(row["memory_mib"]["max"], 100.0)

    def test_models_are_compared_task_by_task_without_token_counts(self):
        other = recorded_cell()
        other.update(run_id="t-r1-hermes-s1-qwen38-lowa", model="qwen38")
        other["reset"]["model"] = "qwen38"
        other["card"]["records"][0].update(model="qwen38", independent_tests_passed=False)
        out = self.report([recorded_cell(), other], models=(["qwen4", "low"], ["qwen38", "low"]))
        self.assertEqual(out["problems"], [])
        both = out["comparison"]["tasks"]["hermes S1"]
        self.assertEqual([both[m]["tests_passed"] for m in ("qwen4-low", "qwen38-low")], [1, 0])
        self.assertEqual(out["comparison"]["order_by_tests_then_time"], {"qwen4-low": ["hermes"], "qwen38-low": ["hermes"]})
        self.assertNotIn("prompt", both["qwen4-low"])

    def test_committed_pilot_without_model_fields_still_reports(self):
        out = series.report(RESULTS / "lb-p1")
        self.assertEqual((out["problems"], out["attempts"], list(out["by_model"])), ([], 16, ["qwen4"]))

    def test_edited_status_missing_rounds_and_mixed_images_are_reported(self):
        cell = recorded_cell()
        cell.update(status="failed", reasons=["tests failed"])
        other = copy.deepcopy(recorded_cell())
        other.update(run_id="t-r2-hermes-s1-qwen4-lowa", round=2, images={"x": 2})
        text = "; ".join(self.report([cell, other], rounds=3)["problems"])
        for expected in ("stored status differs", "another commit or image set", "missing: round 3"):
            self.assertIn(expected, text)


if __name__ == "__main__":
    unittest.main()
