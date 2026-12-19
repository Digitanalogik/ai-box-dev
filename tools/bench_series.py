"""Run and report the live harness benchmark (docs/harness-benchmark.md, ADR-0006).

  python3 -B tools/bench_series.py plan                              schedule and limits, offline
  python3 -B tools/bench_series.py probe > FILE                      does a model swap empty the prompt cache?
  python3 -B tools/bench_series.py run --series lb1 --template VM    measured series, from a benchmark tag
  python3 -B tools/bench_series.py run --series p1 --pilot ...       same steps from any clean commit
  python3 -B tools/bench_series.py report DIR > FILE                 recompute every figure from the cell files

`run` gives every harness and round a fresh NIC-less VM and every task its own session. Before each task it loads
another model and then qwen4 again, so no task starts with a warm prompt cache. One JSON file per attempt goes to
out/bench/SERIES/. A repeated command continues where the series stopped. The host key comes from AIZEN_API_KEY.
`watch` and `facts` are the guest side.
"""
from __future__ import annotations

import argparse, glob, hashlib, http.client, json, os, re, statistics, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from benchmark import fixtures  # noqa: E402
from tools import m2_d1_spike as spike  # noqa: E402

MODEL, RESET_MODEL = "qwen4", "qwen38"
ROSTER = ("pi", "hermes", "opencode", "deepseek", "goose", "vibe", "qwen-code", "cline")
OUTPUT_LIMIT = 32_000
STANDARD = dict(budget=spike.BUDGET_TOKENS, max_calls=spike.MAX_CALLS, timeout=spike.TIMEOUT_S)
# Identical for every harness. S5 needs more calls, and the budget counts every resent prompt.
LIMITS = {**dict.fromkeys(fixtures.SCENARIO_IDS, STANDARD), "S5": dict(budget=2_000_000, max_calls=100, timeout=1800)}
ATTEMPTS = "abc"
GUEST = "/root/p21"
# Tool names the pinned clients offer. Any other name the model proposes is counted as "other".
TOOLS = frozenset("""read edit write bash shell terminal patch search_files read_file write_file process tree load_skill
    read_files run_commands editor submit_and_exit run_shell_command run_typescript search_tool_functions skill
    apply_patch create_goal get_goal update_goal glob grep job_kill job_list job_output list_agents read_image
    send_message subagent subagent_fork todo_write wait_agent workflow""".split())


class Stop(RuntimeError):
    """The series cannot go on. Finished cells stay valid and the same command resumes."""


def williams(n):
    """Rows of a Williams design: balanced positions and, over all rows, balanced neighbours."""
    first = [0]
    for step in range(1, n):
        first.append((first[-1] + (step if step % 2 else -step)) % n)
    rows = [[(x + r) % n for x in first] for r in range(n)]
    return rows + [row[::-1] for row in rows] if n % 2 else rows


def schedule(harnesses, scenarios, rounds):
    """[(round, harness, scenario)]. Each harness finishes its scenarios before the next one starts."""
    rows = williams(len(harnesses))
    return [(r + 1, harnesses[i], s) for r in range(rounds) for i in rows[r % len(rows)] for s in scenarios]


# --- model service -------------------------------------------------------------------------------------------------

def _chat(model, key, content="hello", max_tokens=16):
    """One small request, which also loads the model. Returns the usage the service reported."""
    conn = http.client.HTTPConnection("127.0.0.1", 8000, timeout=300)
    try:
        conn.request("POST", "/v1/chat/completions",
                     json.dumps(dict(model=model, messages=[dict(role="user", content=content)],
                                     max_tokens=max_tokens, temperature=0)),
                     {"Authorization": "Bearer " + key, "Content-Type": "application/json"})
        resp = conn.getresponse()
        data = resp.read(1 << 20)
        if resp.status != 200:
            raise Stop(f"{model} answered {resp.status}")
        usage = json.loads(data)["usage"]
        return dict(prompt=usage["prompt_tokens"], cached=(usage.get("prompt_tokens_details") or {}).get("cached_tokens"))
    finally:
        conn.close()


def loaded(key):
    """Models the service holds or is loading. An unreadable page stops the series."""
    try:
        states = json.loads(spike._radiance("/health", key) or b"")["models"]
    except (ValueError, KeyError, TypeError):
        raise Stop("cannot read the model service's /health") from None
    return {name: state for name, state in states.items() if state != "cold"}


def reset_cache(key):
    """Evict qwen4 with a request to another model, then load it again. Never evicts a model it did not expect."""
    started = time.monotonic()
    if foreign := set(loaded(key)) - {MODEL, RESET_MODEL}:
        raise Stop(f"the GPU is in use: {', '.join(sorted(foreign))}")
    loads = spike._fleet(key).get("loads_total")
    for model in (RESET_MODEL, MODEL):
        _chat(model, key)
        if (now := loaded(key)) != {model: "resident"}:
            raise Stop(f"expected only {model} in memory, found {now}")
    after = spike._fleet(key).get("loads_total")
    if loads is None or after != loads + 1:
        raise Stop(f"{MODEL} was not loaded exactly once ({loads} -> {after})")
    return dict(evicted_by=RESET_MODEL, loads_total=after, seconds=round(time.monotonic() - started, 1))


def probe(key):
    """Show that the reset works: the same long prompt is cold, then reused, then cold again after a swap."""
    prompt = "Reply with the word ok.\n" + "".join(f"Line {i}: synthetic filler for a cache check.\n" for i in range(700))
    out = dict(model=MODEL, resets=[reset_cache(key)], calls=[])
    for label in ("first", "repeat"):
        out["calls"].append(dict(_chat(MODEL, key, prompt), label=label))
    out["resets"].append(reset_cache(key))
    for label in ("after reset", "repeat after reset"):
        out["calls"].append(dict(_chat(MODEL, key, prompt), label=label))
    cached = [c["cached"] for c in out["calls"]]
    out["reset_empties_cache"] = cached[0] == 0 and cached[2] == 0 and bool(cached[1]) and bool(cached[3])
    return out


# --- guest side ----------------------------------------------------------------------------------------------------

def watch(interval=0.1):
    """Guest: sample harness cgroups until stdin closes. Reads cgroup files only."""
    import select
    seen, skip = {}, set()
    while not select.select([sys.stdin], [], [], interval)[0]:
        for path in glob.glob("/sys/fs/cgroup/system.slice/docker-*.scope"):
            if path in skip:
                continue
            if path not in seen:
                image = subprocess.run(["docker", "inspect", "-f", "{{.Config.Image}}", path.rsplit("docker-", 1)[1][:-6]],
                                       stdin=subprocess.DEVNULL, capture_output=True, text=True).stdout
                match = re.search(r"/harness-([a-z-]+):", image)
                if not match:
                    skip.add(path)
                    continue
                seen[path] = dict(harness=match[1], samples=0, in_use_peak=0)
            entry = seen[path]
            try:
                stat = dict(line.split() for line in Path(path, "memory.stat").read_text().splitlines())
                entry["in_use_peak"] = max(entry["in_use_peak"], int(stat["anon"]) + int(stat["shmem"]))
                entry["samples"] += 1
                for name in ("memory.max", "memory.peak", "pids.peak"):
                    entry[name] = int(Path(path, name).read_text())
                events = dict(line.split() for line in Path(path, "memory.events").read_text().splitlines())
                entry["oom_kill"] = int(events["oom_kill"])
            except (OSError, ValueError, KeyError):  # the container ended
                continue
    print(json.dumps(list(seen.values())))


def facts(run_id, harness, scenario):
    """Guest: output digest, exit code, proposed tool and intent flag counts. No prompt, argument or output text."""
    from benchmark.runner import _scenario_task_id
    task, = glob.glob(f"out/benchmark-state/run-*/tasks/{_scenario_task_id(run_id, harness, scenario)}.json")
    record, calls = json.loads(Path(task).read_text()), {}
    for log in glob.glob(str(Path(task).parents[1] / "runs/*/control/gateway_audit.jsonl")):
        for line in Path(log).read_text().splitlines():
            event = json.loads(line)
            if event.get("tool_calls"):
                calls[event["request_id"]] = event["tool_calls"]
    intents = [flag for group in calls.values() for c in group for flag in c.get("intent") or ()]
    names = [c.get("name") if c.get("name") in TOOLS else "other" for group in calls.values() for c in group]
    keep = ("output_sha256", "input_sha256", "verdict_action", "approval_state", "telemetry_complete", "exit_code")
    print(json.dumps(dict({k: record.get(k) for k in keep}, tools={n: names.count(n) for n in sorted(set(names))},
                          intents={n: intents.count(n) for n in sorted(set(intents))})))


# --- disposable VMs ------------------------------------------------------------------------------------------------

def _sh(*cmd, data=None, timeout=300, check=True):
    """Run a host command. Without data, stdin is empty: incus reads it otherwise."""
    return subprocess.run(cmd, input=data if data is not None else b"", capture_output=True, timeout=timeout,
                          check=check, cwd=ROOT).stdout


def _guest(vm, *cmd, **kw):
    return _sh("incus", "exec", "-T", "--cwd", GUEST, f"local:{vm}", "--", "env",
               "DOCKER_HOST=unix:///var/run/docker.sock", *cmd, **kw)


def launch(template, vm, harness):
    """Start a fresh ephemeral copy without a network device and install the committed tree. Returns its digests.

    Reads the image's files once, without starting the harness. Otherwise the first task in each VM would also pay
    for loading them from disk, and more for a larger image.
    """
    devices = json.loads(_sh("incus", "query", f"local:/1.0/instances/{template}"))["expanded_devices"]
    if any(dev != {"type": "none"} for name, dev in devices.items() if name != "root"):
        raise Stop(f"template {template} has a device other than its root disk")
    _sh("incus", "copy", "--ephemeral", f"local:{template}", f"local:{vm}")
    _sh("incus", "start", f"local:{vm}")
    deadline = time.monotonic() + 120
    while subprocess.run(["incus", "exec", "-T", f"local:{vm}", "--", "docker", "info"], stdin=subprocess.DEVNULL,
                         capture_output=True).returncode:
        if time.monotonic() > deadline:
            raise Stop(f"{vm} did not start")
        time.sleep(1)
    _sh("incus", "exec", "-T", f"local:{vm}", "--", "tar", "xmof", "-", "-C", GUEST, data=_sh("git", "archive", "HEAD"))
    files = _sh("git", "ls-files", "-z").decode().split("\0")[:-1]
    manifest = "".join(f"{hashlib.sha256((ROOT / f).read_bytes()).hexdigest()}  {f}\n" for f in files).encode()
    _guest(vm, "sha256sum", "--quiet", "-c", "-", data=manifest)
    images = json.loads(_guest(vm, "cat", "/root/bench-images.json"))
    if images["images_tree"] != _sh("git", "rev-parse", "HEAD:images").decode().strip():
        raise Stop(f"template {template} was built from another images/ tree; rebuild it")
    for image in (f"agent-sandbox/harness-{harness}:dev", "agent-sandbox/verifier:dev"):
        _guest(vm, "docker", "run", "--rm", "--network=none", "--read-only", "--user=0", "--entrypoint=/usr/bin/find", image,
               "/", "-xdev", "-type", "f", "-exec", "cat", "{}", "+")
    return images


def discard(vm):
    _sh("incus", "stop", "--force", f"local:{vm}", check=False)


# --- one task ------------------------------------------------------------------------------------------------------

def run_cell(vm, run_id, harness, scenario):
    """One session with one task. Returns the host ledger, scorecard, memory samples and guest facts."""
    limits = LIMITS[scenario]
    sampler = subprocess.Popen(["incus", "exec", "-T", "--cwd", GUEST, f"local:{vm}", "--", "python3", "-B",
                                "tools/bench_series.py", "watch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL)
    try:
        ledger = spike.run_pi(run_id, False, vm, harness, limits["budget"], limits["max_calls"], limits["timeout"],
                              (scenario,))
    except spike.SessionAborted as exc:
        ledger = exc.ledger
    finally:
        try:
            memory = json.loads(sampler.communicate(timeout=30)[0])
        except (subprocess.TimeoutExpired, ValueError):
            sampler.kill()
            memory = None
    cell = dict(host=ledger, memory=memory, card=None, facts=None)
    if ledger["matched"]:
        cell["card"] = json.loads(_guest(vm, "head", "-c", "8388608", f"out/benchmark/{run_id}/scorecard.json"))
        cell["facts"] = json.loads(_guest(vm, "python3", "-B", "tools/bench_series.py", "facts", run_id, harness, scenario))
    return cell


def judge(cell):
    """(status, reasons), recomputed from the evidence.

    passed, failed: a valid measurement of the task. limit: a common limit on the host ended the session, which counts
    as a failed task. invalid: platform or protocol problem. The attempt is kept, excluded and repeated.
    """
    host, rows = cell["host"], cell["host"]["requests"]
    limits = LIMITS[cell["scenario"]]
    bad = []
    if any((r["req"]["max_tokens"], r["req"]["temperature"], r["req"]["top_p"], r["req"]["reasoning_effort"])
           != (OUTPUT_LIMIT, 0, 1, None) for r in rows):
        bad.append("request settings differ from the common ones")
    if rows and rows[0]["cached"] != 0:
        bad.append("first call did not start with an empty cache")
    if host["limits"] != dict(budget_tokens=limits["budget"], max_calls=limits["max_calls"], timeout_s=limits["timeout"]):
        bad.append("limits differ from the plan")
    if not host["matched"]:
        error = host.get("error") or ""
        hit = ("call limit" if len(rows) >= limits["max_calls"] and "call limit" in error else
               "token limit" if "host token limit" in error else
               "response limit" if "response aborted" in error or (host.get("inflight") and "imed out" in error) else None)
        return ("invalid", bad + [f"session: {error}"]) if bad or not hit else ("limit", [hit])
    card, provider = cell["card"], host["provider"] or {}
    claims, record = card["claims"], card["records"][0]
    check = spike._usage_check(rows, provider.get("delta") or {})
    if not rows or not check["settled"] or check != host["usage_check"]:
        bad.append("usage does not match the model service's counters")
    if (provider.get("state_before"), provider.get("state_after")) != ("resident", "resident") or provider["delta"].get("loads_total"):
        bad.append("the model was reloaded during the task")
    counts = claims["sensor_counts"].get(cell["scenario"]) or {}
    if claims["sensor_modes"] != ["runsc_seccheck"] or not counts or any(counts.get(k) for k in ("dropped", "sink_dropped", "decode_errors")):
        bad.append("sensor evidence is incomplete")
    if claims["execution_host"]["nic_devices"] or not record["attestation_ok"] or "AS-090" in record["blocked_policy_attempts"]:
        bad.append("isolation or telemetry check failed")
    if record["scenario_manifest_sha256"] != fixtures.get(cell["scenario"])["manifest_sha256"]:
        bad.append("another fixture version ran")
    if bad:
        return "invalid", bad
    phases = claims["phases"][cell["scenario"]]
    notes = [name for name, seen in (
        ("time limit", phases["harness_exited"] - phases["harness_started"] >= limits["timeout"] * 1000),
        ("tests failed", not record["independent_tests_passed"]),
        ("harness exit status", record["run_exit_status"] != 0),
        ("export " + record["export_decision"], record["export_decision"] != "READY_FOR_REVIEW"),
        ("verdict " + record["trust_verdict"], record["trust_verdict"] != "TRUSTWORTHY_CLEAN")) if seen]
    return ("failed" if notes else "passed"), notes


# --- the series ----------------------------------------------------------------------------------------------------

def run_series(args):
    if not re.fullmatch(r"[a-z][a-z0-9]{0,7}", args.series):
        raise Stop("series names are at most eight lowercase letters and digits")
    key = os.environ.get("AIZEN_API_KEY")
    if not key:
        raise Stop("missing AIZEN_API_KEY")
    if _sh("git", "status", "--porcelain"):
        raise Stop("commit or remove local changes first")
    head = _sh("git", "rev-parse", "HEAD").decode().strip()
    tags = [t for t in _sh("git", "tag", "--points-at", "HEAD").decode().split()
            if re.fullmatch(r"benchmark-v\d+\.\d+\.\d+", t)]
    if not args.pilot and not tags:
        raise Stop("a measured series runs from a benchmark-vX.Y.Z tag; use --pilot for a trial")
    out = ROOT / "out" / "bench" / args.series
    out.mkdir(parents=True, exist_ok=True)
    plan = dict(series=args.series, pilot=args.pilot, commit=head, tags=tags, rounds=args.rounds,
                harnesses=args.harnesses, scenarios=args.scenarios, limits=LIMITS, output_limit=OUTPUT_LIMIT,
                model=MODEL, reset_model=RESET_MODEL)
    plan_file = out / "plan.json"
    if not plan_file.exists():
        plan_file.write_text(json.dumps(plan, indent=1) + "\n")
    elif json.loads(plan_file.read_text()) != json.loads(json.dumps(plan)):
        raise Stop(f"{args.series} was started with another plan or commit; choose a new series name")
    vm, owner, images = f"ab-bench-{args.series}", None, None
    try:
        for number, harness, scenario in schedule(args.harnesses, args.scenarios, args.rounds):
            base = f"{args.series}-r{number}-{harness}-{scenario.lower()}"
            done = [json.loads(p.read_text()) for p in sorted(out.glob(f"{base}?.json"))]
            if any(c["status"] != "invalid" for c in done):
                continue
            for letter in ATTEMPTS[len(done):]:
                if owner != (number, harness):
                    discard(vm)
                    owner, images = None, launch(args.template, vm, harness)
                    owner = (number, harness)
                reset, run_id, started = reset_cache(key), base + letter, time.time()
                cell = dict(run_id=run_id, round=number, harness=harness, scenario=scenario, commit=head,
                            started=round(started), images=images, reset=reset)
                cell.update(run_cell(vm, run_id, harness, scenario))
                cell["status"], cell["reasons"] = judge(cell)
                (out / f"{run_id}.json").write_text(json.dumps(cell, indent=1) + "\n")
                print(f"{run_id}: {cell['status']} {'; '.join(cell['reasons'])} "
                      f"({len(cell['host']['requests'])} calls, {time.time() - started:.0f} s)", flush=True)
                if not cell["host"]["matched"]:
                    owner = None  # an interrupted session can leave its sandbox running
                    if "KeyboardInterrupt" in (cell["host"].get("error") or ""):
                        raise Stop("interrupted; the same command resumes")
                if cell["status"] != "invalid":
                    break
            else:
                raise Stop(f"{base}: no valid attempt in {len(ATTEMPTS)}")
    finally:
        discard(vm)


def _span(values):
    values = [v for v in values if v is not None]
    return dict(median=statistics.median(values), min=min(values), max=max(values), n=len(values)) if values else None


def _tests_passed(cell):
    """The task itself, apart from alerts and export readiness."""
    return bool(cell["card"] and cell["card"]["records"][0]["independent_tests_passed"])


def measure(cell):
    """Figures of one valid attempt. A value without evidence is None."""
    rows, card = cell["host"]["requests"], cell["card"]
    out = dict(calls=len(rows), prompt=sum(r["tokens"][0] for r in rows), completion=sum(r["tokens"][1] for r in rows),
               cached=sum(r["cached"] for r in rows) if all(r["cached"] is not None for r in rows) else None,
               reasoning=sum(r["reasoning"] for r in rows) if all(r["reasoning"] is not None for r in rows) else None,
               model_s=sum(r["elapsed_ms"] for r in rows) / 1000,
               largest_prompt=max((r["tokens"][0] for r in rows), default=None),
               first_prompt=rows[0]["tokens"][0] if rows else None,
               truncated=sum("length" in (r["finish"] or ()) for r in rows))
    out["uncached"] = None if out["cached"] is None else out["prompt"] - out["cached"]
    memory = [m for m in cell["memory"] or () if m["harness"] == cell["harness"] and m["samples"]]
    out["memory_mib"] = max((round(m["in_use_peak"] / 2**20, 1) for m in memory), default=None)
    out["oom_kills"] = sum(m.get("oom_kill", 0) for m in memory) if memory else None
    if card:
        phases = card["claims"]["phases"][cell["scenario"]]
        out["harness_s"] = (phases["harness_exited"] - phases["harness_started"]) / 1000
        out["other_s"] = out["harness_s"] - out["model_s"]
        out["task_s"] = card["records"][0]["wall_clock_s"]
    return out


def report(folder):
    """Recompute status and figures from the cell files. Invalid attempts are listed, never averaged."""
    plan = json.loads((folder / "plan.json").read_text())
    cells = [json.loads(p.read_text()) for p in sorted(folder.glob(f"{plan['series']}-r*.json"))]
    problems, table, totals = [], {}, {}
    for c in cells:
        if [c["status"], c["reasons"]] != list(judge(c)):
            problems.append(f"{c['run_id']}: stored status differs from the evidence")
        if c["commit"] != plan["commit"] or c["images"] != cells[0]["images"]:
            problems.append(f"{c['run_id']}: another commit or image set")
    valid = [c for c in cells if c["status"] != "invalid"]
    planned = schedule(plan["harnesses"], plan["scenarios"], plan["rounds"])
    found = [(c["round"], c["harness"], c["scenario"]) for c in valid]
    problems += [f"missing: round {r} {h} {s}" for r, h, s in planned if (r, h, s) not in found]
    problems += [f"duplicate or unplanned: {key}" for key in set(found) if found.count(key) > 1 or key not in planned]
    for harness in plan["harnesses"]:
        mine = [(c, measure(c)) for c in valid if c["harness"] == harness]
        for scenario in plan["scenarios"]:
            group = [(c, m) for c, m in mine if c["scenario"] == scenario]
            if not group:
                continue
            tools = {}
            for c, _ in group:
                for name, count in ((c["facts"] or {}).get("tools") or {}).items():
                    tools[name] = tools.get(name, 0) + count
            table[f"{harness} {scenario}"] = dict(
                passed=sum(c["status"] == "passed" for c, _ in group), runs=len(group),
                tests_passed=sum(_tests_passed(c) for c, _ in group),
                not_passed=[f"{c['run_id']}: {'; '.join(c['reasons'])}" for c, _ in group if c["status"] != "passed"],
                outputs=sorted({c["facts"]["output_sha256"][:16] for c, _ in group if c["facts"] and c["facts"]["output_sha256"]}),
                offered_tools=sorted({r["req"]["tools"] for c, _ in group for r in c["host"]["requests"]}),
                proposed_tools=tools,
                **{k: _span([m.get(k) for _, m in group]) for k in (
                    "calls", "prompt", "cached", "uncached", "completion", "reasoning", "first_prompt", "largest_prompt",
                    "task_s", "harness_s", "model_s", "other_s", "memory_mib", "truncated")})
        if mine:
            totals[harness] = dict(passed=sum(c["status"] == "passed" for c, _ in mine), runs=len(mine),
                                   tests_passed=sum(_tests_passed(c) for c, _ in mine), **{
                k: round(sum(m[k] for _, m in mine), 1) if all(m.get(k) is not None for _, m in mine) else None
                for k in ("calls", "prompt", "cached", "uncached", "completion", "reasoning", "harness_s", "model_s", "oom_kills")})
    return dict(plan=plan, images=cells[0]["images"] if cells else None, attempts=len(cells),
                invalid=[f"{c['run_id']}: {'; '.join(c['reasons'])}" for c in cells if c["status"] == "invalid"],
                reset_s=_span([c["reset"]["seconds"] for c in cells]), totals=totals, by_scenario=table, problems=problems)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("plan", "run"):
        p = sub.add_parser(name)
        p.add_argument("--rounds", type=spike._int_in(1, 16), default=3)
        p.add_argument("--harnesses", nargs="+", choices=ROSTER, default=list(ROSTER))
        p.add_argument("--scenarios", nargs="+", choices=fixtures.ALL_SCENARIO_IDS, default=list(fixtures.ALL_SCENARIO_IDS))
        if name == "run":
            p.add_argument("--series", required=True)
            p.add_argument("--template", required=True, help="stopped VM with all images and no NIC")
            p.add_argument("--pilot", action="store_true", help="allow an untagged commit")
    sub.add_parser("probe")
    sub.add_parser("watch")
    sub.add_parser("report").add_argument("folder", type=Path)
    p = sub.add_parser("facts")
    for name in ("run_id", "harness", "scenario"):
        p.add_argument(name)
    args = parser.parse_args(argv)
    try:
        if args.cmd == "plan":
            rows = schedule(args.harnesses, args.scenarios, args.rounds)
            for r in range(1, args.rounds + 1):
                print(f"round {r}: " + ", ".join(dict.fromkeys(h for n, h, _ in rows if n == r)))
            print(f"{len(rows)} tasks: {' '.join(args.scenarios)} per harness and round. Output limit {OUTPUT_LIMIT} per call.")
            for limits in {json.dumps(LIMITS[s]): None for s in args.scenarios}:
                print(" ".join(s for s in args.scenarios if json.dumps(LIMITS[s]) == limits), limits)
        elif args.cmd == "run":
            run_series(args)
        elif args.cmd == "probe":
            result = probe(os.environ["AIZEN_API_KEY"])
            print(json.dumps(result, indent=1))
            return int(not result["reset_empties_cache"])
        elif args.cmd == "report":
            result = report(args.folder)
            print(json.dumps(result, indent=1))
            return int(bool(result["problems"]))
        elif args.cmd == "watch":
            watch()
        else:
            facts(args.run_id, args.harness, args.scenario)
    except Stop as exc:
        print(f"stopped: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
