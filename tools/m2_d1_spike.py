"""M2.2/M2.3 gVisor experiments and P2.1 offline Pi lab with host Qwen4."""
from __future__ import annotations

import argparse, json, os, platform, re, shutil, statistics, subprocess, sys, tempfile, time
from pathlib import Path
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lab.vm0.evidence import NUMBERS, classify_pair
from sensor.gvisor.seccheck_receiver import SeccheckReceiver, parse_trace_list

SESSION_TPL, CONFIG_TPL, CANARY_C = (ROOT / p for p in (
    "lab/vm0/session.template.json", "lab/vm0/config.template.json", "lab/vm0/canary.c"))
RUNSC_STATE = Path("/tmp/m2-runsc-state")  # shared --root: gVisor bind-mounts <root>/null-netns

WORKLOAD_SH = """set -eu
rm -rf /workspace/repo && mkdir -p "$HOME" /workspace/repo/pkg /workspace/repo/tests && cd /workspace/repo
git init -q && git config user.email b@sandbox.local && git config user.name Bench
printf '' > pkg/__init__.py
printf 'def fib(n):\\n a,b=0,1\\n for _ in range(n): a,b=b,a+b\\n return a\\n' > pkg/calc.py
printf 'import pytest\\nfrom pkg.calc import fib\\n@pytest.mark.parametrize("n,w",[(0,0),(1,1),(10,55),(20,6765)]*6)\\ndef test_fib(n,w): assert fib(n)==w\\n' > tests/test_calc.py
git add -A && git commit -q -m init
echo note >> README.md && git status --short >/dev/null && git add README.md && git commit -q -m note
git log --oneline -n 2 >/dev/null && python3 -B -m pytest -q
if [ "${WAIT_EOF:-0}" = "1" ]; then echo READY; cat >/dev/null; fi
"""


def _arch() -> str:
    m = platform.machine().lower()
    if m in ("x86_64", "amd64"): return "amd64"
    if m in ("aarch64", "arm64"): return "arm64"
    raise RuntimeError(f"unsupported arch: {m}")


def _run(cmd: list[str], timeout: int = 15) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)


def _write_session(path: Path, endpoint: str, arch: str) -> None:
    _, _, t_no, ft_no = NUMBERS[arch]
    path.write_text(
        SESSION_TPL.read_text(encoding="utf-8").replace("@TRUNCATE@", str(t_no))
        .replace("@FTRUNCATE@", str(ft_no)).replace("@ENDPOINT@", endpoint), encoding="utf-8")


def _rm_cid(rt: str, st: Path, cid: str) -> None:
    subprocess.run([rt, "--root", str(st), "delete", "--force", cid], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _run_traced_audit(runsc: str, cmd: list[str], cid: str, sock: Path,
                      wait_ready, *, decode_frames: bool, keep_frames: bool) -> dict:
    with SeccheckReceiver(sock, decode_frames=decode_frames, keep_frames=keep_frames) as rx:
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        trace_info, rcs, ready = {"raw": "", "parsed": False}, [None, None, None], False
        try:
            ready = bool(wait_ready(rx, proc))
            time.sleep(0.1)
            if proc.poll() is None:
                p_rc = _run([runsc, "--root", str(RUNSC_STATE), "pause", cid], 5).returncode
                tl = _run([runsc, "--root", str(RUNSC_STATE), "trace", "list", cid], 5)
                time.sleep(0.05)
                r_rc = _run([runsc, "--root", str(RUNSC_STATE), "resume", cid], 5).returncode
                rcs, trace_info = [p_rc, tl.returncode, r_rc], parse_trace_list(tl.stdout + "\n" + tl.stderr)
            if proc.stdin is not None:
                proc.stdin.close()
                proc.stdin = None
            out, err = proc.communicate(timeout=15)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            _rm_cid(runsc, RUNSC_STATE, cid)
        return {"rc": proc.returncode, "ready": ready, "rcs": rcs, "trace_list": trace_info,
                "snap": rx.snapshot(), "frames": list(rx.decoded_frames), "out": out, "err": err}


def _run_canary(runsc: str, canary_bin: Path, mode: str, arch: str, *, listen: bool) -> dict:
    with tempfile.TemporaryDirectory(prefix=f"m22-{mode}-") as td:
        base, ro_dir, bundle = Path(td), Path(td) / "ro", Path(td) / "bundle"
        ro_dir.mkdir(mode=0o755)
        (ro_dir / "canary").write_text("ro\n", encoding="utf-8")
        os.chmod(ro_dir / "canary", 0o666)  # world-writable so O_WRONLY tests ro mount (EROFS=30)
        rootfs = bundle / "rootfs"
        for sub in ("proc", "dev", "ro"):
            (rootfs / sub).mkdir(parents=True, exist_ok=True)
        shutil.copy2(canary_bin, rootfs / "canary")
        os.chmod(rootfs / "canary", 0o755)
        (bundle / "config.json").write_text(
            CONFIG_TPL.read_text(encoding="utf-8").replace("@MODE@", mode)
            .replace("@ROOTFS@", str(rootfs)).replace("@RO@", str(ro_dir)), encoding="utf-8")
        sock, sess, cid = base / "seccheck.sock", base / "session.json", uuid4().hex + uuid4().hex
        _write_session(sess, str(sock), arch)
        cmd = [runsc, "--root", str(RUNSC_STATE), "--network=none",
               "--pod-init-config", str(sess), "run", "--bundle", str(bundle), cid]
        if not listen:
            res = _run(cmd, 15)
            _rm_cid(runsc, RUNSC_STATE, cid)
            return {"case": "outage_refusal", "ignore_setup_error": False, "returncode": res.returncode,
                    "refused_startup": res.returncode != 0, "stderr": res.stderr.strip()[:400]}
        res = _run_traced_audit(
            runsc, cmd, cid, sock,
            lambda rx, p: rx.wait_for(lambda r: p.poll() is not None or sum(
                1 for _, l, f, e in r.decoded_frames if e is None and l == "SYSCALL_CLOSE" and f and f.get("phase") == "exit"
            ) >= 2, timeout_s=8.0), decode_frames=True, keep_frames=True)
        return {"case": mode, "cid": cid, "canary_exit_code": res["rc"], "markers_reached": res["ready"],
                "pause_list_resume_rc": res["rcs"], "trace_list": res["trace_list"],
                "classify_pair": classify_pair(res["frames"], arch, cid),
                "receiver": res["snap"], "stderr": res["err"].strip()[:300], "stdout": res["out"].strip()[:200]}


def run_m22(runsc: str) -> dict:
    arch = _arch()
    RUNSC_STATE.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="m22-bin-") as bd:
        canary_bin = Path(bd) / "canary"
        subprocess.run(["gcc", "-O2", "-static", "-o", str(canary_bin), str(CANARY_C)], check=True)
        outage = _run_canary(runsc, canary_bin, "idle", arch, listen=False)
        idle = _run_canary(runsc, canary_bin, "idle", arch, listen=True)
        erofs = _run_canary(runsc, canary_bin, "erofs", arch, listen=True)
    return {
        "stage": "M2.2", "arch": arch, "runsc": runsc, "results": [outage, idle, erofs],
        "summary": {
            "outage_refused": outage["refused_startup"], "idle_exit_ok": idle["canary_exit_code"] == 0,
            "erofs_exit_errno30": erofs["canary_exit_code"] == 30,
            "erofs_externally_observed": len(erofs["receiver"]["erofs_events"]) >= 1,
            "idle_classify_pair": idle["classify_pair"], "erofs_classify_pair": erofs["classify_pair"],
            "any_drops": any(r["receiver"]["max_header_dropped"] > 0 or (r["trace_list"].get("dropped_max") or 0) > 0 for r in (idle, erofs)),
            "any_decode_errors": any(r["receiver"]["decode_error_count"] > 0 for r in (idle, erofs)),
        },
    }


def _workload_cfg(rootfs: Path, workspace: Path, *, wait_eof: bool) -> dict:
    return {
        "ociVersion": "1.0.2", "hostname": "m23-bench", "root": {"path": str(rootfs), "readonly": True},
        "process": {
            "terminal": False, "user": {"uid": 10001, "gid": 10001},
            "args": ["/bin/sh", "-c", WORKLOAD_SH], "cwd": "/workspace", "noNewPrivileges": True,
            "env": ["PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/tmp/sandbox-home", "TMPDIR=/tmp",
                    "PYTHONDONTWRITEBYTECODE=1", "GIT_CONFIG_NOSYSTEM=1",
                    "GIT_CONFIG_GLOBAL=/tmp/sandbox-home/.gitconfig", f"WAIT_EOF={'1' if wait_eof else '0'}"],
            "capabilities": {k: [] for k in ("bounding", "effective", "inheritable", "permitted", "ambient")},
        },
        "mounts": [
            {"destination": "/proc", "type": "proc", "source": "proc"},
            {"destination": "/dev", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "mode=755", "size=65536k"]},
            {"destination": "/tmp", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "nodev", "mode=1777", "size=131072k"]},
            {"destination": "/workspace", "type": "bind", "source": str(workspace), "options": ["rbind", "rw"]},
        ],
        "linux": {"namespaces": [{"type": t} for t in ("pid", "ipc", "uts", "mount", "network")]},
    }


def run_m23(runsc: str, image: str, repeats: int, *, decode_frames: bool) -> dict:
    arch, runc = _arch(), shutil.which("runc")
    if not runc:
        raise RuntimeError("runc not found in PATH")
    RUNSC_STATE.mkdir(parents=True, exist_ok=True)
    dk = _run(["docker", "run", "--rm", "--runtime=runsc", "--network=none", "--entrypoint", "/bin/sh",
               image, "-c", "git --version && pytest --version && python3 -c 'print(42)'"], 30)
    docker_smoke = {"ok": dk.returncode == 0, "rc": dk.returncode, "stdout": dk.stdout.strip()[:200], "stderr": dk.stderr.strip()[:200]}
    with tempfile.TemporaryDirectory(prefix="m23-bench-") as td:
        base, rootfs, workspace, bundle = Path(td), Path(td) / "rootfs", Path(td) / "workspace", Path(td) / "bundle"
        rootfs.mkdir()
        dcid = subprocess.check_output(["docker", "create", image, "/bin/true"], text=True).strip()
        try:
            p1 = subprocess.Popen(["docker", "export", dcid], stdout=subprocess.PIPE)
            p2 = subprocess.Popen(["tar", "-C", str(rootfs), "-xf", "-"], stdin=p1.stdout)
            assert p1.stdout is not None
            p1.stdout.close()
            if p2.wait() != 0 or p1.wait() != 0:
                raise RuntimeError("docker export / tar extract failed")
        finally:
            subprocess.run(["docker", "rm", "-f", dcid], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        workspace.mkdir(mode=0o777)
        os.chown(workspace, 10001, 10001)
        bundle.mkdir()
        (bundle / "config.json").write_text(json.dumps(_workload_cfg(rootfs, workspace, wait_eof=False)), encoding="utf-8")
        timings: dict[str, list[float]] = {"runc": [], "runsc_plain": [], "runsc_seccheck": []}
        seccheck_runs: list[dict] = []
        for mode in ("runc", "runsc_plain", "runsc_seccheck"):
            for i in range(repeats):
                cid, rt = f"m23-{mode}-{i}-{uuid4().hex[:8]}", (runc if mode == "runc" else runsc)
                st = (base / f"st-runc-{i}") if mode == "runc" else RUNSC_STATE
                st.mkdir(exist_ok=True)
                if mode == "runsc_seccheck":
                    sock, sess = base / f"sc-{i}.sock", base / f"sess-{i}.json"
                    _write_session(sess, str(sock), arch)
                    cmd = [runsc, "--root", str(st), "--network=none", "--pod-init-config", str(sess), "run", "--bundle", str(bundle), cid]
                    with SeccheckReceiver(sock, decode_frames=decode_frames, keep_frames=False) as rx:
                        t0 = time.monotonic()
                        res = _run(cmd, 60)
                        dt = (time.monotonic() - t0) * 1000.0
                        time.sleep(0.05)
                        seccheck_runs.append({"iter": i, "wall_ms": round(dt, 1), **rx.snapshot()})
                else:
                    t0 = time.monotonic()
                    res = _run([rt, "--root", str(st), *([] if mode == "runc" else ["--network=none"]), "run", "--bundle", str(bundle), cid], 60)
                    dt = (time.monotonic() - t0) * 1000.0
                _rm_cid(rt, st, cid)
                if res.returncode != 0:
                    raise RuntimeError(f"{mode} iter {i} failed (rc={res.returncode}): out={res.stdout[:200]!r} err={res.stderr[:200]!r}")
                timings[mode].append(dt)
        (bundle / "config.json").write_text(json.dumps(_workload_cfg(rootfs, workspace, wait_eof=True)), encoding="utf-8")
        sock, sess, cid = base / "sc-a.sock", base / "sess-a.json", f"m23-a-{uuid4().hex[:8]}"
        _write_session(sess, str(sock), arch)
        audit = _run_traced_audit(
            runsc, [runsc, "--root", str(RUNSC_STATE), "--network=none", "--pod-init-config", str(sess), "run", "--bundle", str(bundle), cid],
            cid, sock, lambda _rx, p: any(ln.strip() == "READY" for ln in p.stdout), decode_frames=decode_frames, keep_frames=False)
    stats = {k: {"p50_ms": round(statistics.median(v), 1),
                 "p95_ms": round(sorted(v)[min(len(v) - 1, int(round((len(v) - 1) * 0.95)))], 1),
                 "samples_ms": [round(x, 1) for x in v]} for k, v in timings.items()}
    bp50, bp95 = stats["runc"]["p50_ms"] or 1.0, stats["runc"]["p95_ms"] or 1.0
    return {
        "stage": "M2.3", "arch": arch, "image": image, "repeats": repeats, "decode_frames": decode_frames,
        "docker_runsc_smoke": docker_smoke, "timings": stats,
        "overhead_vs_runc": {"runsc_plain_p50_x": round(stats["runsc_plain"]["p50_ms"] / bp50, 2),
                             "runsc_seccheck_p50_x": round(stats["runsc_seccheck"]["p50_ms"] / bp50, 2),
                             "runsc_seccheck_p95_x": round(stats["runsc_seccheck"]["p95_ms"] / bp95, 2)},
        "seccheck_runs": seccheck_runs,
        "trace_list_audit": {"pause_list_resume_rc": audit["rcs"], "trace_list": audit["trace_list"], "receiver": audit["snap"]},
    }


# Harnesses the host Qwen4 relay may run. Each needs a wrapper image in the run VM.
RELAY_HARNESSES = ("pi", "hermes", "opencode", "goose", "deepseek", "vibe", "cline", "qwen-code")
# Per-task limits of the standard series. A larger task raises them on the command line, and
# the host ledger records the values used. The budget reserves one token per request byte.
BUDGET_TOKENS, MAX_CALLS, TIMEOUT_S = 200_000, 32, 600
# Models of the host service and the thinking levels each accepts (ADR-0007). Runs without thinking are left out.
# To compare another model, add it here.
MODELS = {"qwen4": ("low", "high", "xhigh"), "qwen38": ("low", "medium", "xhigh")}
RESPONSE_S = 300  # longest single reply; the gateway waits a little longer, so the host decides


def _pi_guest(run_id, scenarios, harness="pi", budget=BUDGET_TOKENS, timeout=TIMEOUT_S, model="qwen4"):
    """Private, one-run gateway endpoint. Stdout carries only framed requests."""
    import threading
    from http.server import BaseHTTPRequestHandler
    from benchmark.runner import BenchmarkConfig, run_benchmark
    from gateway.server import publish_unix_server

    class Adapter(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            if self.path != "/v1/chat/completions" or "Authorization" in self.headers:
                return self.send_error(403)
            size = int(self.headers["Content-Length"])
            if not 0 < size <= 1 << 20:
                return self.send_error(413)
            body = self.rfile.read(size)
            if len(body) != size:
                return self.send_error(400)
            prefix = f"{self.headers['X-Task-ID']} {self.headers['X-Request-ID']} {size}\n"
            with lock:
                sys.stdout.buffer.write(prefix.encode() + body)
                sys.stdout.buffer.flush()
                kind = sys.stdin.buffer.readline(8)
                if kind not in (b"sse\n", b"json\n"):
                    return self.send_error(502)
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream" if kind == b"sse\n" else "application/json")
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                while True:
                    line = sys.stdin.buffer.readline(8)
                    if not line:
                        return  # never synthesize a complete response on pipe failure
                    n = int(line)
                    data = sys.stdin.buffer.read(n)
                    if len(data) != n:
                        return
                    try:
                        self.wfile.write(b"%x\r\n%s\r\n" % (n, data))
                    except OSError:
                        sys.stdout.buffer.write(b"cancel\n")
                        sys.stdout.buffer.flush()
                        return
                    if not n:
                        return

    lock = threading.Lock()
    with tempfile.TemporaryDirectory() as tmp:
        path = tmp + "/model.sock"
        with publish_unix_server(path, Adapter) as relay:
            threading.Thread(target=relay.serve_forever, daemon=True).start()
            base = f"out/benchmark/{run_id}/scorecard"
            outcome = run_benchmark(BenchmarkConfig(
                base + ".json", base + ".html", harness=harness, data_class="internal", model=model,
                upstream_model=model, pi_socket=path, seccheck=True, timeout_s=timeout, budget_tokens=budget,
                run_id=run_id, scenarios=scenarios))
            relay.shutdown()
    # Reconcile the same sanitized, ID-deduplicated measurements we publish.
    calls = [[scenario, call["request"], call["tokens"]]
             for scenario, events in outcome.dossier["claims"]["gateway_calls"].items()
             for call in events if call["dispatched"]]
    print("done " + json.dumps(calls), flush=True)


def _qwen_body(raw, limits, model="qwen4", reasoning=None):
    """Rebuild the request for the model the operator chose. A reasoning level overrides the client's, like sampling."""
    from gateway.server import BENCHMARK_SAMPLING, strict_json_loads, rebuild_openai, scan_and_redact_body
    request = strict_json_loads(raw)
    if request.get("model") != model:
        raise ValueError("unexpected model")
    body, cap = rebuild_openai(request, limits)
    body.update(model=model, max_tokens=cap, **BENCHMARK_SAMPLING)
    if reasoning is not None:
        body["reasoning_effort"] = reasoning
    if body.get("stream"):
        body["stream_options"] = {"include_usage": True}
    body, findings, _ = scan_and_redact_body(body)
    if findings:
        raise ValueError("host content check failed")
    encoded = json.dumps(body, ensure_ascii=False, allow_nan=False).encode()
    return encoded, len(encoded) + 16 * len(body["messages"]) + cap, bool(body.get("stream"))


def _request_meta(body):
    """Sampling and size of the host-built request. None means the server default applied."""
    req = json.loads(body)
    return dict(bytes=len(body), messages=len(req["messages"]), tools=len(req.get("tools") or ()),
                max_tokens=req["max_tokens"], stream=bool(req.get("stream")),
                **{k: req.get(k) for k in ("temperature", "top_p", "seed", "reasoning_effort",
                                           "frequency_penalty", "presence_penalty", "top_k")})


def _radiance(path, key, limit=1 << 20):
    """Fixed read-only GET on the local model service; None on any failure."""
    import http.client
    conn = http.client.HTTPConnection("127.0.0.1", 8000, timeout=30)
    try:
        conn.request("GET", path, headers={"Authorization": "Bearer " + key})
        resp = conn.getresponse()
        data = resp.read(limit)
        return data if resp.status == 200 else None
    except (OSError, ValueError, http.client.HTTPException):
        return None
    finally:
        conn.close()


ENGINE = {"vllm:prompt_tokens_total": "prompt_tokens_total", "vllm:prefix_cache_hits_total": "cached_tokens_total",
          "vllm:generation_tokens_total": "generated_tokens_total",
          "radiance:client_disconnect_total": "disconnects_total"}


def _fleet(key, model="qwen4"):
    """The model's counters and gauges from the service's Prometheus page, plus its health state.
    Engine counters are exact per model and count every client, cut calls included."""
    text, out = (_radiance("/metrics", key) or b"").decode("utf-8", "replace"), {}
    label = re.escape(model)
    pairs = re.findall(rf'(?m)^radiance_fleet_(\w+)\{{model="{label}"\}} ([0-9.eE+-]+)$', text)
    for name, reason, value in re.findall(rf'(?m)^((?:radiance|vllm):\w+)\{{model_name="{label}",engine="0"'
                                          r'(?:,finished_reason="(\w{1,16})")?\} ([0-9.eE+-]+)$', text):
        if name in ENGINE or (reason and name == "vllm:request_success_total"):
            pairs.append((ENGINE.get(name) or f"requests_{reason}_total", value))
    for name, value in pairs:
        try:
            out[name] = float(value)
        except ValueError:
            continue
    try:
        out["state"] = str(json.loads(_radiance("/health", key) or b"{}")["models"][model])[:16]
    except (ValueError, KeyError, TypeError):
        out["state"] = None
    return out


def _provider(key, before, name="qwen4"):
    """Session view of the model service: identity it reports, and counter deltas.
    Self-reported by the service. A failure here never costs the reconciled calls."""
    try:
        after = _fleet(key, name)
        # /props can load a cold model. Keep counter deltas even when identity
        # is unavailable, including final telemetry after an interrupted run.
        model, props = {}, {}
        if after.get("state") == "resident":
            model = json.loads(_radiance(f"/v1/models/{name}", key) or b"{}")
            props = json.loads(_radiance(f"/props?model={name}", key) or b"{}")
        settings = props.get("default_generation_settings") or {}
        sampling = settings.get("params") or {}
        return dict(
            model_file=os.path.basename(str(props.get("model_path") or model.get("root") or "")) or None,
            max_model_len=model.get("max_model_len"), n_ctx=settings.get("n_ctx"),
            total_slots=props.get("total_slots"), build=props.get("build_info"),
            defaults={k: sampling.get(k) for k in ("temperature", "top_k", "top_p", "min_p")},
            state_before=before.get("state"), state_after=after.get("state"),
            delta={k: round(after[k] - before[k], 6) for k in after
                   if k.endswith(("_total", "_count", "_sum")) and isinstance(before.get(k), float)},
            after={k: after.get(k) for k in ("model_resident", "vram_bytes", "load_seconds")})
    except Exception as exc:  # noqa: BLE001 - diagnostics only
        return {"error": type(exc).__name__}


def _usage_check(rows, delta):
    """Settle the host's per-call usage against the engine counters. Those count every client of
    the model, so any difference (a cut call, a lost record, another client) leaves it unsettled."""
    host = {"prompt": sum(r["tokens"][0] for r in rows), "generated": sum(r["tokens"][1] for r in rows),
            "cached": sum(r["cached"] or 0 for r in rows)}
    for reason in (f for r in rows for f in r["finish"] or ()):
        host[reason] = host.get(reason, 0) + 1
    names = {"prompt_tokens_total": "prompt", "generated_tokens_total": "generated", "cached_tokens_total": "cached"}
    server = {names.get(k) or k[9:-6]: int(v) for k, v in delta.items()
              if k in names or (k.startswith("requests_") and v)}
    gap = {k: server.get(k, 0) - host.get(k, 0) for k in host.keys() | server.keys()
           if server.get(k, 0) != host.get(k, 0)}
    return dict(host=host, server=server, unaccounted=gap, disconnects=int(delta.get("disconnects_total", 0)),
                settled="prompt" in server and not gap and not delta.get("disconnects_total"))


class SessionAborted(RuntimeError):
    """The session ended early. Carries the host ledger, the only trusted usage record."""

    def __init__(self, reason, ledger):
        super().__init__(reason)
        self.ledger = ledger


def _admit_run_vm(name, env):
    """Admit a disposable run VM: running ephemeral KVM guest, root disk, all other devices masked."""
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,61}[a-z0-9]", name):
        raise ValueError("invalid VM name")
    vm = json.loads(subprocess.run(["incus", "query", f"local:/1.0/instances/{name}"], env=env,
                                   stdin=subprocess.DEVNULL, capture_output=True, timeout=15,
                                   check=True).stdout)
    devices = vm["expanded_devices"]
    root = devices.get("root", {})
    if (vm["type"] != "virtual-machine" or vm["status"] != "Running" or vm["ephemeral"] is not True
            or root.get("type") != "disk" or root.get("path") != "/" or "source" in root
            or any(dev != {"type": "none"} for key, dev in devices.items() if key != "root")
            or any(key.startswith("raw.") for key in vm["expanded_config"])):
        raise ValueError(f"refusing {name}: need a running ephemeral VM with a root disk and no NIC")


def run_pi(run_id, suite, vm, harness="pi", budget=BUDGET_TOKENS, max_calls=MAX_CALLS, timeout=TIMEOUT_S,
           scenarios=None, model="qwen4", reasoning=None):
    """Host only. The operator names the VM; Incus must show a disposable, networkless guest.
    No destinations, commands or provider headers come from the VM. `scenarios` overrides `suite`.
    `reasoning` is the thinking level sent with every request. None leaves it to the client and the service."""
    import hashlib, http.client, select, signal, threading
    from benchmark.runner import _scenario_task_id, parse_scenarios
    from gateway.server import StreamSniffer, load_config, prompt_cache_state, provider_details
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,39}", run_id):
        raise ValueError("invalid run ID")
    if harness not in RELAY_HARNESSES:
        raise ValueError("invalid harness")
    if model not in MODELS or reasoning not in (None, *MODELS[model]):
        raise ValueError("invalid model or reasoning level")
    selected = parse_scenarios(scenarios) if scenarios else None
    scenarios = selected or (("S1", "S2", "S3", "S4") if suite else ("S1",))
    tasks = {_scenario_task_id(run_id, harness, s): s for s in scenarios}
    limits = load_config()["limits"]
    key = os.environ.get("AIZEN_API_KEY")
    if not key:
        raise ValueError("missing host key")
    env = {k: os.environ[k] for k in ("PATH", "HOME", "USER", "LANG") if k in os.environ}
    vm = vm.removeprefix("local:")
    _admit_run_vm(vm, env)
    cmd = ["incus", "exec", "-T", "--cwd", "/root/p21", f"local:{vm}",
           "--", "timeout", str((timeout + 60) * len(tasks)), "env", "-u", "LOCAL_AI_API_KEY",
           "DOCKER_HOST=unix:///var/run/docker.sock", "python3", "-Bu", "tools/m2_d1_spike.py",
           "pi", "--guest", "--harness", harness, "--run-id", run_id, "--budget-tokens", str(budget),
           "--timeout-s", str(timeout), "--model", model] + (["--scenarios", *selected] if selected else ["--suite"] if suite else [])
    seen, rows, before, inflight, failure = set(), [], None, None, None
    remaining = dict.fromkeys(tasks, budget)
    line_limit = 1024 + 64 * max_calls * len(tasks)  # the guest's last line lists every call in under 64 bytes
    # Select the largest AMD device by VRAM, independent of card enumeration.
    devices = [p for p in Path("/sys/class/drm").glob("card[0-9]*/device")
               if (p / "vendor").is_file() and (p / "vendor").read_text().strip() == "0x1002"
               and (p / "mem_info_vram_total").is_file()]
    gpu = max(devices, key=lambda p: int((p / "mem_info_vram_total").read_text()), default=None)
    samples, stop = [], threading.Event()

    def sample():
        while gpu and not stop.wait(.2):
            try:
                samples.append((int((gpu / "gpu_busy_percent").read_text()),
                                int((gpu / "mem_info_vram_used").read_text())))
            except (OSError, ValueError):
                return

    def expired(*_):
        raise TimeoutError("Pi session timed out")

    child = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, env=env)
    old = signal.signal(signal.SIGALRM, expired)
    signal.alarm((timeout + 75) * len(tasks))
    threading.Thread(target=sample, daemon=True).start()
    try:
        while True:
            header = child.stdout.readline(line_limit)
            if header.startswith(b"done "):
                expected = [[r["scenario"], r["request"], r["tokens"]] for r in rows]
                if (json.loads(header[5:]) != expected or not rows
                        or child.wait(timeout=10) != 0):
                    raise RuntimeError("guest and host audit mismatch")
                break
            match = re.fullmatch(rb"(bmk-[a-z-]{1,16}-s[1-5]-[a-f0-9]{12}) ([a-f0-9-]{36}) ([0-9]{1,7})\n", header)
            if not match:
                raise RuntimeError("guest closed or invalid frame")
            task, rid, size = (x.decode() for x in match.groups())
            if (task not in tasks or rid in seen or not 0 < int(size) <= limits["max_request_bytes"]
                    or sum(r["scenario"] == tasks[task] for r in rows) >= max_calls):
                raise ValueError("invalid task, repeated request or call limit")
            raw = child.stdout.read(int(size))
            if len(raw) != int(size):
                raise EOFError("short request")
            body, reserve, stream = _qwen_body(raw, limits, model, reasoning)
            if reserve > remaining[task]:
                raise ValueError("host token limit")
            if before is None:  # first admitted call: the service's state before any dispatch
                before = _fleet(key, model)
            start = time.monotonic()
            inflight = dict(scenario=tasks[task], request=hashlib.sha256(rid.encode()).hexdigest()[:16],
                            relayed_bytes=0, ttft_ms=None, req=_request_meta(body), cache_state="unknown")
            conn = http.client.HTTPConnection("127.0.0.1", 8000, timeout=RESPONSE_S)
            try:
                conn.request("POST", "/v1/chat/completions", body,
                             {"Authorization": "Bearer " + key, "Content-Type": "application/json"})
                resp = conn.getresponse()
                headers_ms = round(1000 * (time.monotonic() - start))
                mime = "text/event-stream" if stream else "application/json"
                if resp.status != 200 or resp.getheader("Content-Type", "").split(";")[0] != mime:
                    raise RuntimeError(f"model response refused ({resp.status})")
                child.stdin.write(b"sse\n" if stream else b"json\n")
                sniff, data, first = StreamSniffer("openai"), bytearray(), None
                while part := resp.read1(8192):
                    data.extend(part)
                    if (len(data) > limits["max_response_bytes"] or time.monotonic()-start > RESPONSE_S
                            or key.encode() in data[-len(part)-len(key):] or select.select([child.stdout], [], [], 0)[0]):
                        raise RuntimeError("response aborted")
                    if stream:
                        sniff.feed(part)
                        if first is None and sniff.saw_first_token:
                            first = round(1000 * (time.monotonic()-start))
                    child.stdin.write(f"{len(part)}\n".encode() + part)
                    child.stdin.flush()
                    inflight.update(relayed_bytes=len(data), ttft_ms=first)
                if stream:
                    if not sniff.complete:
                        raise ValueError("missing final SSE usage")
                    tokens = [sniff.usage["in"], sniff.usage["out"]]
                    details = dict(sniff.details, finish_reasons=sniff.finish[:8])
                else:
                    parsed = json.loads(data)
                    usage, details = parsed["usage"], provider_details(parsed)
                    tokens = [usage["prompt_tokens"], usage["completion_tokens"]]
                if not all(type(t) is int and t >= 0 for t in tokens) or sum(tokens) > reserve:
                    raise ValueError("invalid model usage")
                remaining[task] -= sum(tokens)
                seen.add(rid)
                rows.append(dict(scenario=inflight["scenario"], request=inflight["request"], tokens=tokens,
                                 ttft_ms=first, elapsed_ms=round(1000*(time.monotonic()-start)),
                                 headers_ms=headers_ms, req=inflight["req"],
                                 cache_state=prompt_cache_state(details.get("cached_tokens"), details.get("timings")),
                                 finish=details.get("finish_reasons"), reasoning=details.get("reasoning_tokens"),
                                 cached=details.get("cached_tokens"), server=details.get("timings"),
                                 fingerprint=details.get("fingerprint")))
                inflight = None
                child.stdin.write(b"0\n")
                child.stdin.flush()
            finally:
                conn.close()
    except (Exception, KeyboardInterrupt) as exc:  # keep the ledger: the only trusted usage record
        failure = exc
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old)
        stop.set()
        try:
            child.stdin.close()
        except BrokenPipeError:
            pass
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=10)
        child.stdout.close()
    if failure is not None and inflight is not None:
        time.sleep(1)  # let the service count the dropped call before its counters are read
    provider = _provider(key, before, model) if before is not None else None
    ledger = dict(run_id=run_id, harness=harness, model=model, reasoning=reasoning, matched=failure is None, requests=rows, gpu_samples=len(samples),
                  limits=dict(budget_tokens=budget, max_calls=max_calls, timeout_s=timeout, response_s=RESPONSE_S),
                  provider=provider, gpu_sample_interval_ms=200,
                  usage_check=_usage_check(rows, provider["delta"]) if provider and "delta" in provider else None,
                  gpu_busy_mean_pct=round(statistics.mean(a for a, _ in samples), 2) if samples else None,
                  vram_total_bytes=int((gpu / "mem_info_vram_total").read_text()) if gpu else None,
                  gpu_busy_peak_pct=max((a for a, _ in samples), default=None),
                  vram_peak_bytes=max((b for _, b in samples), default=None))
    if failure is not None:
        reason = f"{type(failure).__name__}: {failure}"
        ledger.update(error=re.sub(r"[^ -~]", "?", reason)[:160], inflight=inflight)
        raise SessionAborted(reason, ledger) from failure
    return ledger


def _int_in(low, high):
    """argparse type: an integer within a closed range."""
    def parse(text):
        value = int(text)
        if not low <= value <= high:
            raise argparse.ArgumentTypeError(f"must be between {low} and {high}")
        return value
    return parse


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    pi = sub.add_parser("pi", help="Chat harness with seccheck and host Qwen4 in the offline lab")
    pi.add_argument("--run-id", required=True)
    pick = pi.add_mutually_exclusive_group()
    pick.add_argument("--suite", action="store_true", help="S1-S4 in one session (default: S1 alone)")
    pick.add_argument("--scenarios", nargs="+", choices=("S1", "S2", "S3", "S4", "S5"),
                      help="these scenarios in one session; S5 runs only when named here")
    pi.add_argument("--harness", choices=RELAY_HARNESSES, default="pi")
    pi.add_argument("--model", choices=tuple(MODELS), default="qwen4")
    pi.add_argument("--reasoning", help="thinking level for every request, one of the model's own "
                    + "; ".join(f"{m}: {', '.join(levels)}" for m, levels in MODELS.items()))
    pi.add_argument("--vm", default="", help="host: running ephemeral run VM, e.g. local:ib-01")
    pi.add_argument("--budget-tokens", type=_int_in(1, 10_000_000), default=BUDGET_TOKENS,
                    help="per task, on gateway and host (default: %(default)s)")
    pi.add_argument("--max-calls", type=_int_in(1, 1000), default=MAX_CALLS,
                    help="per task, enforced by the host, which ends the session (default: %(default)s)")
    pi.add_argument("--timeout-s", type=_int_in(1, 3600), default=TIMEOUT_S,
                    help="per task (default: %(default)s)")
    pi.add_argument("--guest", action="store_true", help=argparse.SUPPRESS)
    for name in ("m22", "m23"):
        sp = sub.add_parser(name)
        sp.add_argument("--runsc", default="/usr/local/bin/runsc")
        if name == "m23":
            sp.add_argument("--image", default="agent-sandbox/base:dev")
            sp.add_argument("--repeats", type=int, default=5)
            sp.add_argument("--no-decode", action="store_true")
    args = p.parse_args(argv)
    if args.cmd == "pi":
        if args.guest:
            return _pi_guest(args.run_id, tuple(args.scenarios or ()) or (("S1", "S2", "S3", "S4") if args.suite else ("S1",)),
                             args.harness, args.budget_tokens, args.timeout_s, args.model)
        try:
            print(json.dumps(run_pi(args.run_id, args.suite, args.vm, args.harness, args.budget_tokens,
                                    args.max_calls, args.timeout_s, args.scenarios, args.model, args.reasoning), indent=2))
        except SessionAborted as exc:
            print(json.dumps(exc.ledger, indent=2))
            raise SystemExit(f"session aborted, usage not settled: {exc}") from None
        return
    out = run_m22(args.runsc) if args.cmd == "m22" else run_m23(args.runsc, args.image, args.repeats, decode_frames=not args.no_decode)
    print(json.dumps(out, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
