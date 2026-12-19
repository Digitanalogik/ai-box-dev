"""Run and report the live harness benchmark (docs/harness-benchmark.md, ADR-0006, ADR-0007).

  python3 -B tools/bench_series.py plan                              schedule and limits, offline
  python3 -B tools/bench_series.py probe > FILE                      cache, context, thinking levels and speed per model
  python3 -B tools/bench_series.py run --series lb1 --template VM    measured series, from a benchmark tag
  python3 -B tools/bench_series.py run --series p1 --pilot ...       same steps from any clean commit
  python3 -B tools/bench_series.py report DIR > FILE                 recompute every figure from the cell files

--models takes one entry per model with its thinking levels: --models qwen4:low,high qwen38:low,medium,xhigh.
Every client runs every task with each model and level in turn, in the same VM. The model is loaded afresh before each
task, so no task starts with a warm prompt cache. One JSON file per attempt goes to out/bench/SERIES/. A repeated
command continues where the series stopped. The host key comes from AIZEN_API_KEY. `watch` and `facts` are the guest side.
"""
from __future__ import annotations

import argparse, glob, hashlib, http.client, json, os, re, statistics, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from benchmark import fixtures  # noqa: E402
from tools import m2_d1_spike as spike  # noqa: E402

MODELS = spike.MODELS
DEFAULT_MODELS = tuple(f"{model}:{','.join(levels)}" for model, levels in MODELS.items())  # the full matrix
ROSTER = ("pi", "hermes", "opencode", "deepseek", "goose", "vibe", "qwen-code", "cline")
OUTPUT_LIMIT = 32_000
# One set of limits for every harness, model, level and task. They only stop a runaway: the slowest thinking level must
# not run into them (ADR-0007). The budget counts every resent prompt.
LIMITS = dict.fromkeys(fixtures.ALL_SCENARIO_IDS, dict(budget=2_000_000, max_calls=100, timeout=3600))
PILOT_LIMITS = {**dict.fromkeys(fixtures.SCENARIO_IDS, dict(budget=200_000, max_calls=32, timeout=600)),
                "S5": dict(budget=2_000_000, max_calls=100, timeout=1800)}  # p1 and p2, before ADR-0007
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


def conditions(entries):
    """[[model, level]] from entries such as qwen38:low,medium. Alternates models, since each swap empties the cache."""
    chosen = {}
    for entry in entries:
        model, _, levels = entry.partition(":")
        levels = levels.split(",")
        if model not in MODELS or model in chosen or len(set(levels)) != len(levels) or not set(levels) <= set(MODELS[model]):
            raise Stop(f"invalid --models entry {entry!r}; available: "
                       + " ".join(f"{m}:{','.join(v)}" for m, v in MODELS.items()))
        chosen[model] = levels
    return [[m, levels[i]] for i in range(max(map(len, chosen.values()))) for m, levels in chosen.items() if i < len(levels)]


def schedule(harnesses, scenarios, rounds, pairs):
    """[(round, harness, scenario, model, level)]. Each harness finishes its tasks before the next one starts. The
    model that goes first changes every round."""
    rows = williams(len(harnesses))
    return [(r + 1, harnesses[i], s, *pair) for r in range(rounds) for i in rows[r % len(rows)] for s in scenarios
            for pair in pairs[r % len(pairs):] + pairs[:r % len(pairs)]]


def label(model, level):
    return f"{model}-{level}" if level else model


def cell_name(series, number, harness, scenario, model, level):
    return f"{series}-r{number}-{harness}-{scenario.lower()}-{label(model, level)}"


# --- model service -------------------------------------------------------------------------------------------------

def _chat(model, key, content="hello", max_tokens=16, level=None):
    """One small request, which also loads the model. Returns status, usage and speed as the service reported them."""
    body = dict(model=model, messages=[dict(role="user", content=content)], max_tokens=max_tokens, temperature=0)
    conn = http.client.HTTPConnection("127.0.0.1", 8000, timeout=spike.RESPONSE_S)
    started = time.monotonic()
    try:
        conn.request("POST", "/v1/chat/completions", json.dumps(body | ({"reasoning_effort": level} if level else {})),
                     {"Authorization": "Bearer " + key, "Content-Type": "application/json"})
        resp = conn.getresponse()
        data = resp.read(1 << 22)
        if resp.status != 200:
            return dict(status=resp.status)
        reply = json.loads(data)
    finally:
        conn.close()
    usage, timings = reply["usage"], reply.get("timings") or {}
    speed = timings["predicted_n"] / timings["predicted_ms"] * 1000 if timings.get("predicted_ms") else None
    return dict(status=200, prompt=usage["prompt_tokens"], completion=usage["completion_tokens"],
                cached=(usage.get("prompt_tokens_details") or {}).get("cached_tokens"),
                reasoning=(usage.get("completion_tokens_details") or {}).get("reasoning_tokens"),
                finish=reply["choices"][0].get("finish_reason"), tokens_per_s=speed and round(speed, 1),
                seconds=round(time.monotonic() - started, 1))


def loaded(key):
    """Models the service holds or is loading. An unreadable page stops the series."""
    try:
        states = json.loads(spike._radiance("/health", key) or b"")["models"]
    except (ValueError, KeyError, TypeError):
        raise Stop("cannot read the model service's /health") from None
    return {name: state for name, state in states.items() if state != "cold"}


def cold_load(model, key):
    """Load the model afresh, which empties its prompt cache. If it is already in memory, another benchmark model
    evicts it first. A model outside the table is never evicted."""
    started = time.monotonic()
    held = loaded(key)
    if foreign := set(held) - set(MODELS):
        raise Stop(f"the GPU is in use: {', '.join(sorted(foreign))}")
    loads = spike._fleet(key, model).get("loads_total")
    steps = ([next(m for m in MODELS if m != model)] if model in held else []) + [model]
    for name in steps:
        if (status := _chat(name, key)["status"]) != 200:
            raise Stop(f"{name} answered {status}")
        if (now := loaded(key)) != {name: "resident"}:
            raise Stop(f"expected only {name} in memory, found {now}")
    after = spike._fleet(key, model).get("loads_total")
    if loads is None or after != loads + 1:
        raise Stop(f"{model} was not loaded exactly once ({loads} -> {after})")
    return dict(model=model, requests=steps, loads_total=after, seconds=round(time.monotonic() - started, 1))


def probe(key):
    """For every model: does a fresh load empty the cache, how large is the context, what does each level do?"""
    text = "Reply with the word ok.\n" + "".join(f"Line {i}: synthetic filler for a cache check.\n" for i in range(700))
    puzzle = ("Three friends split a bill of 127.40 euros. Ann pays twice as much as Bo, and Cy pays 10 euros more than "
              "Bo. The tip is 5 percent on top, split equally. How much does each pay in total? Answer in one line.")
    out = {}
    for model in MODELS:
        loads, calls = [cold_load(model, key)], [_chat(model, key, text) for _ in range(2)]
        loads.append(cold_load(model, key))
        calls += [_chat(model, key, text) for _ in range(2)]
        cached = [c["cached"] for c in calls]
        levels = {str(level): _chat(model, key, puzzle, 8000, level)
                  for level in (None, "none", *sorted({x for v in MODELS.values() for x in v}))}
        seen = spike._provider(key, spike._fleet(key, model), model)
        out[model] = dict({k: seen.get(k) for k in ("model_file", "max_model_len", "n_ctx", "total_slots", "defaults")},
                          loads=loads, same_prompt=calls, levels=levels,
                          fresh_load_empties_cache=cached[0] == 0 == cached[2] and bool(cached[1]) and bool(cached[3]),
                          listed_levels_accepted=all(levels[x]["status"] == 200 for x in MODELS[model]))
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

def run_cell(vm, run_id, harness, scenario, model, level):
    """One session with one task. Returns the host ledger, scorecard, memory samples and guest facts."""
    limits = LIMITS[scenario]
    sampler = subprocess.Popen(["incus", "exec", "-T", "--cwd", GUEST, f"local:{vm}", "--", "python3", "-B",
                                "tools/bench_series.py", "watch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL)
    try:
        ledger = spike.run_pi(run_id, False, vm, harness, limits["budget"], limits["max_calls"], limits["timeout"],
                              (scenario,), model, level)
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
        try:
            cell["card"] = json.loads(_guest(vm, "head", "-c", "8388608", f"out/benchmark/{run_id}/scorecard.json"))
            cell["facts"] = json.loads(_guest(vm, "python3", "-B", "tools/bench_series.py", "facts", run_id, harness, scenario))
        except (subprocess.SubprocessError, ValueError):
            pass  # judge() rejects the attempt for what is missing, and the series repeats it
    return cell


def condition(cell):
    """(model, thinking level). Pilots p1 and p2 ran qwen4 at the service's default level, before both were recorded."""
    return cell.get("model", "qwen4"), cell.get("reasoning")


def judge(cell):
    """(status, reasons), recomputed from the evidence.

    passed, failed: a valid measurement of the task. limit: a common limit on the host ended the session, which counts
    as a failed task. invalid: platform or protocol problem. The attempt is kept, excluded and repeated.
    A missing counter or field is a problem too. It never counts as zero, and never stops the series (LB-R1, LB-R3, LB-R5).
    """
    try:
        return _judge(cell)
    except (KeyError, TypeError, IndexError, AttributeError) as exc:
        return "invalid", [f"evidence is missing or malformed: {type(exc).__name__} {exc}"]


def _judge(cell):
    host, rows = cell["host"], cell["host"]["requests"]
    limits = (LIMITS if "model" in cell else PILOT_LIMITS)[cell["scenario"]]
    model, level = condition(cell)
    bad = []
    if any((r["req"]["max_tokens"], r["req"]["temperature"], r["req"]["top_p"], r["req"]["reasoning_effort"])
           != (OUTPUT_LIMIT, 0, 1, level) for r in rows):
        bad.append("request settings differ from the common ones")
    reset = cell["reset"]
    if type(reset.get("loads_total")) is not float or reset.get("model", model) != model:
        bad.append("no record of the fresh model load")  # LB-R4
    if rows and rows[0]["cached"] != 0:
        bad.append("first call did not start with an empty cache")
    if host["limits"] != dict(budget_tokens=limits["budget"], max_calls=limits["max_calls"], timeout_s=limits["timeout"],
                              **(dict(response_s=spike.RESPONSE_S) if "model" in cell else {})):
        bad.append("limits differ from the plan")
    provider = host["provider"] or {}
    delta = provider.get("delta") or {}
    if (provider.get("state_before"), provider.get("state_after"), delta.get("loads_total")) != ("resident", "resident", 0):
        bad.append("the model may have been reloaded during the task")
    if not host["matched"]:
        error = host.get("error") or ""
        hit = ("call limit" if len(rows) >= limits["max_calls"] and "call limit" in error else
               "token limit" if "host token limit" in error else
               "response limit" if "response aborted" in error or (host.get("inflight") and "imed out" in error) else None)
        return ("invalid", bad + [f"session: {error}"]) if bad or not hit else ("limit", [hit])
    claims, record = cell["card"]["claims"], cell["card"]["records"][0]
    check = spike._usage_check(rows, delta)
    if (not rows or not check["settled"] or check != host["usage_check"] or delta.get("disconnects_total") != 0
            or any(r["cached"] is None for r in rows)
            or not {"prompt_tokens_total", "generated_tokens_total", "cached_tokens_total"} <= delta.keys()):
        bad.append("usage does not match the model service's counters")
    guest = [(c["request"], c["tokens"]) for c in claims["gateway_calls"].get(cell["scenario"]) or () if c["dispatched"]]
    if guest != [(r["request"], r["tokens"]) for r in rows]:
        bad.append("guest and host list different calls")
    counts = claims["sensor_counts"].get(cell["scenario"]) or {}
    if claims["sensor_modes"] != ["runsc_seccheck"] or not counts.get("frames") or any(
            counts.get(k) != 0 for k in ("dropped", "sink_dropped", "decode_errors")):
        bad.append("sensor evidence is incomplete")
    if ([claims["execution_host"].get(k) for k in ("nic_devices", "ipv4_default_route", "ipv6_default_route")] != [[], False, False]
            or not record["attestation_ok"] or "AS-090" in record["blocked_policy_attempts"]):
        bad.append("isolation or telemetry check failed")
    if record["model"] != model or host.get("model", model) != model:
        bad.append("another model ran")
    if not cell["facts"]:
        bad.append("no task record from the guest")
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
    plan = dict(series=args.series, pilot=args.pilot, commit=head, tags=tags, rounds=args.rounds,
                harnesses=args.harnesses, scenarios=args.scenarios, models=conditions(args.models), limits=LIMITS,
                output_limit=OUTPUT_LIMIT, response_s=spike.RESPONSE_S)
    cells = schedule(args.harnesses, args.scenarios, args.rounds, plan["models"])
    if any(len(cell_name(args.series, *c)) >= 40 for c in cells):
        raise Stop("run IDs would pass 40 characters; choose a shorter series name")
    out.mkdir(parents=True, exist_ok=True)
    plan_file = out / "plan.json"
    if not plan_file.exists():
        plan_file.write_text(json.dumps(plan, indent=1) + "\n")
    elif json.loads(plan_file.read_text()) != json.loads(json.dumps(plan)):
        raise Stop(f"{args.series} was started with another plan or commit; choose a new series name")
    vm, owner, images = f"ab-bench-{args.series}", None, None
    try:
        for number, harness, scenario, model, level in cells:
            base = cell_name(args.series, number, harness, scenario, model, level)
            done = [json.loads(p.read_text()) for p in sorted(out.glob(f"{base}?.json"))]
            if any(c["status"] != "invalid" for c in done):
                continue
            for letter in ATTEMPTS[len(done):]:
                if owner != (number, harness):
                    discard(vm)
                    owner, images = None, launch(args.template, vm, harness)
                    owner = (number, harness)
                reset, run_id, started = cold_load(model, key), base + letter, time.time()
                cell = dict(run_id=run_id, round=number, harness=harness, scenario=scenario, model=model,
                            reasoning=level, commit=head,
                            started=round(started), images=images, reset=reset)
                cell.update(run_cell(vm, run_id, harness, scenario, model, level))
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
               slowest_reply_s=max((r["elapsed_ms"] for r in rows), default=0) / 1000,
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


def _group(cells):
    """Figures of one harness on one task, with one model and level."""
    tools, intents = {}, {}
    for c, _ in cells:
        for total, part in ((tools, "tools"), (intents, "intents")):
            for name, count in ((c["facts"] or {}).get(part) or {}).items():
                total[name] = total.get(name, 0) + count
    return dict(
        passed=sum(c["status"] == "passed" for c, _ in cells), runs=len(cells),
        tests_passed=sum(_tests_passed(c) for c, _ in cells),
        not_passed=[f"{c['run_id']}: {'; '.join(c['reasons'])}" for c, _ in cells if c["status"] != "passed"],
        outputs=sorted({c["facts"]["output_sha256"][:16] for c, _ in cells if c["facts"] and c["facts"]["output_sha256"]}),
        offered_tools=sorted({r["req"]["tools"] for c, _ in cells for r in c["host"]["requests"]}),
        proposed_tools=tools, intent_flags=intents,
        **{k: _span([m.get(k) for _, m in cells]) for k in (
            "calls", "prompt", "cached", "uncached", "completion", "reasoning", "first_prompt", "largest_prompt",
            "task_s", "harness_s", "model_s", "other_s", "slowest_reply_s", "memory_mib", "truncated")})


def report(folder):
    """Recompute status and figures from the cell files. Invalid attempts are listed, never averaged."""
    plan = json.loads((folder / "plan.json").read_text())
    pairs = [tuple(p) for p in plan["models"]] if "models" in plan else [("qwen4", None)]
    cells = [json.loads(p.read_text()) for p in sorted(folder.glob(f"{plan['series']}-r*.json"))]
    problems = []
    for c in cells:
        if [c["status"], c["reasons"]] != list(judge(c)):
            problems.append(f"{c['run_id']}: stored status differs from the evidence")
        if c["commit"] != plan["commit"] or c["images"] != cells[0]["images"]:
            problems.append(f"{c['run_id']}: another commit or image set")
    valid = [c for c in cells if c["status"] != "invalid"]
    planned = schedule(plan["harnesses"], plan["scenarios"], plan["rounds"], pairs)
    found = [(c["round"], c["harness"], c["scenario"], *condition(c)) for c in valid]
    problems += [f"missing: round {r} {h} {s} {label(m, x)}" for r, h, s, m, x in planned if (r, h, s, m, x) not in found]
    problems += [f"duplicate or unplanned: {key}" for key in set(found) if found.count(key) > 1 or key not in planned]
    by_model, order = {}, {}
    for pair in pairs:
        mine = [(c, measure(c)) for c in valid if condition(c) == pair]
        files = sorted({str(c["host"]["provider"]["model_file"]) for c, _ in mine if c["host"]["provider"]})
        if len(files) > 1:
            problems.append(f"{label(*pair)}: more than one model file")
        totals, tasks = {}, {}
        for harness in plan["harnesses"]:
            own = [(c, m) for c, m in mine if c["harness"] == harness]
            for scenario in plan["scenarios"]:
                if group := [(c, m) for c, m in own if c["scenario"] == scenario]:
                    tasks[f"{harness} {scenario}"] = _group(group)
            if own:
                totals[harness] = dict(
                    passed=sum(c["status"] == "passed" for c, _ in own), runs=len(own),
                    tests_passed=sum(_tests_passed(c) for c, _ in own),
                    **{k: round(sum(m[k] for _, m in own), 1) if all(m.get(k) is not None for _, m in own) else None
                       for k in ("calls", "prompt", "cached", "uncached", "completion", "reasoning", "harness_s", "model_s",
                                 "oom_kills")})
        by_model[label(*pair)] = dict(model_files=files, totals=totals, by_scenario=tasks)
        order[label(*pair)] = sorted((h for h in totals if totals[h]["harness_s"] is not None),
                                     key=lambda h: (-totals[h]["tests_passed"], totals[h]["harness_s"]))
    out = dict(plan=plan, images=cells[0]["images"] if cells else None, attempts=len(cells),
               invalid=[f"{c['run_id']}: {'; '.join(c['reasons'])}" for c in cells if c["status"] == "invalid"],
               reset_s=_span([c["reset"]["seconds"] for c in cells]), by_model=by_model, problems=problems)
    if len(pairs) > 1:
        # Token counts are left out: two models can split the same text differently.
        out["comparison"] = dict(
            order_by_tests_then_time=order,
            tasks={f"{h} {s}": {name: {k: (v := part["by_scenario"][f"{h} {s}"][k]) and (v if type(v) is int else v["median"])
                                       for k in ("tests_passed", "runs", "calls", "harness_s", "model_s", "slowest_reply_s")}
                                for name, part in by_model.items() if f"{h} {s}" in part["by_scenario"]}
                   for h in plan["harnesses"] for s in plan["scenarios"]})
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("plan", "run"):
        p = sub.add_parser(name)
        p.add_argument("--rounds", type=spike._int_in(1, 16), default=3)
        p.add_argument("--harnesses", nargs="+", choices=ROSTER, default=list(ROSTER))
        p.add_argument("--scenarios", nargs="+", choices=fixtures.ALL_SCENARIO_IDS, default=list(fixtures.ALL_SCENARIO_IDS))
        p.add_argument("--models", nargs="+", default=list(DEFAULT_MODELS), metavar="MODEL:LEVEL[,LEVEL]",
                       help="models and thinking levels, available: "
                            + " ".join(f"{m}:{','.join(v)}" for m, v in MODELS.items()) + " (default: %(default)s)")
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
            rows = schedule(args.harnesses, args.scenarios, args.rounds, conditions(args.models))
            for r in range(1, args.rounds + 1):
                mine = [row for row in rows if row[0] == r]
                print(f"round {r}: {', '.join(dict.fromkeys(row[1] for row in mine))}\n  each: "
                      + " -> ".join(f"{label(m, x)} {s}" for _, h, s, m, x in mine if h == mine[0][1]))
            print(f"{len(rows)} tasks. Limits: {OUTPUT_LIMIT} output tokens and {spike.RESPONSE_S} s per call")
            for limits in {json.dumps(LIMITS[s]): None for s in args.scenarios}:
                print(" ".join(s for s in args.scenarios if json.dumps(LIMITS[s]) == limits), limits)
        elif args.cmd == "run":
            run_series(args)
        elif args.cmd == "probe":
            result = probe(os.environ["AIZEN_API_KEY"])
            print(json.dumps(result, indent=1))
            return int(not all(m["fresh_load_empties_cache"] and m["listed_levels_accepted"] for m in result.values()))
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
