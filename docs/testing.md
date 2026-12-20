# 3-Tier Safe Testing Strategy & Incus KVM Lab Runbook

This testing model keeps your daily-driver Ubuntu workstation clean while letting you verify real container isolation, kernel runtimes (`runsc`, `seccheck`), and live third-party coding harnesses safely inside a LAN-isolated disposable KVM VM.

---

## 1. The 3 Testing Tiers

| Tier | Command / Scope | Privileges & Boundary | What It Verifies |
|---|---|---|---|
| **Tier 1 · Unprivileged Fast Suite** | `make check` | None (pure Python, temp dirs, about 5 seconds) | Tests covering all 3 v1 JSON Schemas (`audit_event`, `decision`, `action_receipt`), gateway rebuilder/budget/multi-part DLP/barrier, SQLite WAL collector & enforcer, `O_NOFOLLOW` diff/export gate, `seccheck` `SOCK_SEQPACKET` receiver, preflight parser, worktree helper, traceability & recursive doc links. |
| **Tier 2 · Unarmed Docker Suite (VM-First)** | `make test-docker` | Rootful Docker (`DOCKER_HOST=unix:///var/run/docker.sock`) inside the LAN-isolated Incus KVM VM, or host `docker` group for **unarmed synthetic probes only** (`mode="rootless"` fails closed with a clear diagnostic in PoC v1 per `FBL-03`/`CBN-01`) — **no `iptables`, `mount -o loop`, `bpftrace`, or `sudo`**. | Real containers on isolated `--internal` `/24` networks, `llm-gateway` + `mock-llm` or loopback-only local AI (check the binding explicitly, the driver rejects wildcard `0.0.0.0`/`::` listeners it detects in the same namespace), `/proc` attestation (incl. `ro-host-bind` rejection), pre-dispatch Collector-clock JSON & SSE Evidence Barrier, blocking DLP, `.git/hooks` hold, IPv6-mapped SSRF block, fork limits and verifier process cleanup. Set `SANDBOX_RUN_SECCHECK=1` in the prepared offline VM to include the runsc control and outage test. **Host limit:** Docker `--internal` does not block unrelated host services on `0.0.0.0`, and `docker` group is root-equivalent — reserve untrusted repos and third-party harnesses strictly for Tier 3 KVM. |
| **Tier 3 · Disposable LAN-Isolated Incus KVM VM** | `tools/incus_lab.sh` | Root **inside the disposable VM only** (host `/dev/kvm`), isolated by Incus `agent-sandbox-offline` / `online` ACLs (`P0.1` 7/7 live-verified). | Pinned `runsc` installation & live `make preflight`, real `seccheck` Unix-socket EROFS visibility & drop-rate benchmark (`M2`), Pi with VM-local Qwen3 (P1), and the [instrumented Pi and workstation Qwen4 run](#reproduce-the-pi-and-qwen4-experiment) with a seventh Docker control test enabled (P2.1), and the [supervised round](results/live-round-2026-12-18.md) on a NIC-less run VM with an inside-out probe and fault injection. Hermes 0.19.0 ran three S1–S4 suites in the [harness comparison](results/harness-compare-2026-12-18.md). |

---

### Offline contracts

[CI](../.github/workflows/ci.yml) runs `make check PYTHON=/usr/bin/python3` on pushes and pull requests. This adds the HTML roadmap build to the unittest discovery previously run by `make test PYTHON=/usr/bin/python3`.

Follow [the reporting rule](../AGENTS.md#offline-contracts). An unfiltered `gh run list --limit 1` may return another branch. For the public Actions API, set `branch` and `sha` to the pushed branch name and full SHA. These defaults assume the current tip was just pushed. No credentials are needed or stored.

```bash
branch=$(git branch --show-current)
sha=$(git rev-parse HEAD)
set -o pipefail
curl -qfsSG https://api.github.com/repos/Digitanalogik/ai-box-dev/actions/workflows/ci.yml/runs \
  --data-urlencode event=push --data-urlencode "branch=$branch" --data-urlencode "head_sha=$sha" |
  jq -r 'if .total_count == 0 then "missing" else
    .workflow_runs[] | [.head_branch,.head_sha,.html_url,.status,(.conclusion // "pending")] | @tsv end'
```

Verify the returned branch and SHA. Report API errors as unavailable. For a PR, inspect the `pull_request` run and its checked-out merge SHA separately in Actions.

### Step 4 reproduction

Use [QUICKSTART-LIVE §5](fi/QUICKSTART-LIVE.md) to create a fresh offline copy of `runsc-ready`. Rebuild the verifier from the runner commit before `make test-docker`. The updated benign test requires `baseline_tests_used=True`. A stale verifier can accept the CLI option and still omit this field.

Check the standalone S1 row before running S1–S4. Compare the results with the [two Pi suites](results/pi-study-2026-12-16.md). A completed suite can include a failed task. The [D1 spike](results/d1-gvisor-spike-2026-12-16.md) and these Pi runs used different runtimes.

### Host inference probe

**2026-12-16 · `addd3f5` · [Pi connection](architecture.md#host-inference-for-an-offline-pi-run).** The gateway in an offline Incus VM reached the workstation's `qwen4` API for two fixed requests and withheld a request when the Collector fell behind. There was no Pi process, Docker workload, kernel sensor, verifier or export. No runtime or release verdict follows from it.

**Host observation.** Authenticated `GET /models` on `127.0.0.1:8000` returned 200 and listed `qwen4` among 12 models. The alias does not establish model weights or context capacity. On the host, `ss -H -ltn 'sport = :8000'` showed `0.0.0.0:8000`. The [runner](../benchmark/runner.py) accepted the configured loopback URL, but the [P1.3 binding check](../orchestrator/docker_driver.py) refused the wildcard listener in that namespace (CBN-01). A check in the guest can see only guest sockets. LAN reachability was not tested. Host networking and Radiance configuration were unchanged.

**Owner context.** Radiance runs directly on the workstation. The wildcard listener was enabled so LibreChat running in Docker could reach the host REST API. The [deployment options](architecture.md#host-inference-for-an-offline-pi-run) include a restricted proxy, containerized inference and a possible future connection to a workplace AIMO server.

**Method.** This was a one-off test with temporary processes. To repeat the measurement, use an ephemeral copy of `runsc-ready` with the offline ACL, uplink down, no default route and an archived checkout. Keep the host key out of the Incus command and guest environment.

1. Run a test client, `GatewayService`, `SQLiteStore`, `Collector` and a temporary loopback HTTP adapter in the guest as UID/GID 65534 via `incus exec -T`. Use a disposable virtual key for `internal`, `coder` mapped to `qwen4`, 5,000 tokens and 10 requests/minute. Register a synthetic sensor and send `source_ready`. Hold its watermark still for the first request (500 ms barrier timeout), then advance it every 10 ms.
2. On the host, prepare two bodies with `rebuild_openai` at temperature zero. Ask for the sum of 3 and 4 as a digit (128 output tokens maximum), then as a single inert `record_sum` call with an integer `value` (256 maximum, SSE with usage). Compare each adapter body byte for byte with the expected request in order. Only send the **host-built** body on a match, adding authorization locally for `POST /v1/chat/completions`. Return JSON or SSE body chunks through the pipes, limited to 4 MiB per response. Never execute a tool.
3. Count host POSTs independently and compare with the gateway audit. Check the JSON answer and parse the SSE with `StreamSniffer`. Separately close the guest adapter with the watermark advancing, retry both response modes, inspect the reservation states and discard the VM.

| Condition | Gateway result | Barrier | Host POSTs | Measured result |
|---|---|---:|---:|---|
| Stalled watermark, JSON | 503 `monitoring_unavailable` | 500 ms | 0 | No model response |
| Advancing, JSON | 200 allow | 26 ms | 1 | Correct digit, 36 input + 17 output tokens |
| Advancing, SSE | 200 allow | 26 ms | 1 | One correct tool proposal, 185 + 35 tokens, complete stream, gateway TTFT 158 ms |
| Adapter stopped, JSON and SSE | 503 `upstream_unavailable` twice | 31 ms each | 0 | Both reservations `released` |

The completed run used **273 reported tokens**. An earlier setup attempt made one additional JSON POST (36 + 17 tokens), bringing the total to 326 across three POSTs. Its SSE request stopped before dispatch because the expected JSON field order differed. Only the temporary host fixture changed before the repeat. These are individual observations, unsuitable for throughput estimates. The outage test covered refusal before connection. An interrupted [SSE response can omit final usage](https://developers.openai.com/api/reference/resources/chat), so test disconnects and budget reconciliation before allowing variable workloads.

### M3.5 Radiance reasoning calibration

The host-only calibration CLI landed on master in `4b48351`. Use a revision that contains the CLI. Reserve the GPU and pause all other inference clients, including Cline. Live mode uses host-only `AIZEN_API_KEY` and Radiance 2.5.0 at `127.0.0.1:8000`. It never changes server configuration, follows redirects or retries.

**Check residency first.** Require `GET /health` to report `models.qwen4 == "resident"` before reading `/props?model=qwen4`. Stop on cold, loading, missing or unreadable state. Repeat the check before reading properties at the end of the session, including after an interruption. A properties request can load a cold model, evict another model and invalidate the counter baseline. Warm-up belongs outside the measurement window.

```bash
python3 -B -m tools.m3_reasoning_calibration         # offline plan without credentials
python3 -B -m tools.m3_reasoning_calibration --live  # 14 sequential requests, redacted JSON on stdout
```

The seven Chat cases run in JSON and SSE with temperature 0, top_p 1 and max_tokens 2048. Omit both controls, vary `reasoning_effort` alone (minimal, low, medium, high), then try `chat_template_kwargs.enable_thinking` alone (false, true) directly on the host. Keep these template controls out of the sandbox gateway.

The [2026-12-18 evidence](results/m35-reasoning-calibration-2026-12-18.json) recorded thinking by default, off for minimal, on for low and high, and HTTP 400 for medium. The two template controls matched their requested modes. JSON and SSE usage matched per case. The server defaults were temperature 1.0 and top_p 0.95. Exit 0 with `"halt": null` signals a complete series. Retain the partial report on failure. Keep missing counts distinct from zero and unknown modes out of controlled comparisons.

### Tagged benchmark preparation

Follow [M3](ROADMAP.md#56-tagged-harness-benchmark) and the [study protocol](harness-benchmark.md#tagged-comparison). Use the Pi and Hermes procedure below with the [OpenCode](../images/harnesses/README.md#opencode-cli-m33), [Goose](../images/harnesses/README.md#goose-cli-m316), [DeepSeek Harness](../images/harnesses/README.md#deepseek-harness-cli-m34), [Vibe](../images/harnesses/README.md#vibe-cli-m318), [Cline](../images/harnesses/README.md#cline-cli-m315) or [Qwen Code](../images/harnesses/README.md#qwen-code-cli-m314) build and launch settings. All six passed live S1 in the [pilot](results/lb-pilot-2026-12-19.md) and were measured in [LB1](https://git.viest.in/lb1-v1/). Repeat the steps below for a new client, version or protocol.

1. Build pinned images in an isolated preparation VM. Record provenance, turn off provisioning access, stop and snapshot before running third-party harnesses. Check template ancestry (C5). Use separate NIC-less run copies. Never mount a development worktree.
2. Require an unattended S1 pass for **each** client, including Pi and Hermes. Use fresh state without a display, interactive terminal, browser login, saved session or startup downloads. Disable catalog refresh, telemetry, update checks, title generation and auxiliary models where supported. Inspect startup and task traces for background connections and match every model dispatch against the host ledger and provider counters. Unexplained model traffic blocks admission. Record missing observations as unknown. Confirm the standard task input, workspace edit, process exit, verifier result and review readiness. Record peak memory and process counts, effective output limit and reasoning settings per the [protocol](harness-benchmark.md#controls-and-schedule).
3. For each new protocol, check the selected local model can return a tool request, accept its synthetic result and finish with accountable usage. Validate JSON and SSE, including a cut stream. Prove a blocked synthetic secret and a sensor outage prevent subsequent dispatch. Verify the gateway and host each rebuild permitted input, enforce limits and keep credentials out of the guest. Keep the upstream path fixed per approved client.
4. Before tagging, run `make check`, the Docker suite with `SANDBOX_RUN_SECCHECK=1` inside the VM and S1 pilots. Record failed or unsupported cases. Reconcile guest calls, host dispatches and Radiance counters, including aborted usage. A missing match excludes that measurement from efficiency summaries.
5. Before stopping each pilot VM, [check the evidence](#reading-pilot-evidence). Copy the bounded scorecard JSON and sensor summary, validate them on the host and match request references to the host ledger. Save the redacted ledger with `_request_meta` (expect `tools=4` for OpenCode 2.6.4, `tools=5` for Goose 1.64.0, `tools=22` for DeepSeek Harness 0.3.0-rc.4, `tools=7` for Vibe 3.2.7 and `tools=4` for Qwen Code 0.30.6), `usage_check` and cgroup peaks. Commit the files and a SHA-256 manifest. Label scripted data separately and leave provider reconciliation unknown for those runs.
6. For the measured series, use a clean checkout of the published tag for the host, archive that SHA to the guest and rebuild the witness and images from the same source. Verify the pinned image and fixture digests before each series. Replace the historical template and run IDs below. Stop the run VM after an interrupted session. Report only redacted metadata, checksums and host-rendered results.

#### Common Chat output limit

Use the [M3.19 implementation map](adr/0005-common-chat-output-limit.md#implementation-map) for all eight clients. Record the revision, image digest, CLI version and run ID for each test. Keep earlier 2,048-token pilots and the M3.5 calibration as historical evidence.

1. Run `python3 -B -m unittest -v tests.test_harness_wrappers tests.test_benchmark_runner tests.test_p1_live_runner` and `make check`. Verify every wrapper declares 32,000 and the internal profile admits 32,000 and refuses 32,001. A runner argument alone cannot configure a third-party CLI.
2. Rebuild changed images offline. Run `SANDBOX_RUN_SECCHECK=1 make test-docker` in the prepared VM. Start with a scripted S1 for each client in a fresh NIC-less copy. Follow the [Cline replay](results/cl-s1-18.md#reproduction) with each client's own tool schema. Scripted replies require no GPU. The host `pi --harness` command below uses live inference.
3. Require at least one dispatched call. Match request references and usage, check the client limit at gateway input and verify `req.max_tokens == 32000` after rebuilding on every call, including retries and auxiliary calls. Record only bounded metadata. Require successful attestation, exit 0, one changed file, independent tests passed and `READY_FOR_REVIEW`. An empty matching ledger cannot pass.
4. With an exclusive GPU window, repeat live S1 under common limits, including Pi and Hermes. Require `matched=true` and `usage_check.settled=true` before S1–S4. Report reasoning, finish reasons and truncations. Keep scripted usage separate from Radiance counters and all pilots separate from tagged measurements.
5. Before tagging, measure long responses against the relay's 300 s limit and 4 MiB response cap, including SSE framing. Check the larger reservation against remaining task tokens and the 131,072-token context, especially Vibe's 99,072 summary threshold. A short S1 cannot establish that a full 32,000-token reply fits. Report the first limiting factor or mark it unmeasured. Keep existing limits until Tatu decides on any change.

#### Live series

[bench_series.py](../tools/bench_series.py) runs the comparison under [ADR-0006](adr/0006-cold-cache-series.md). [ADR-0007](adr/0007-models-and-reasoning-levels.md) adds the models and thinking levels. It needs `AIZEN_API_KEY` on the host, a clean checkout and a stopped template VM with all images.

```bash
# 1. Template, offline. Repeat after any change under images/.
incus copy local:agent-sandbox-golden-01/hermes-build-27d9844 local:agent-sandbox-bench-01 </dev/null
incus config device remove agent-sandbox-bench-01 eth0
incus config device add agent-sandbox-bench-01 eth0 none
sh reviews/live-benchmark/build_images.sh agent-sandbox-bench-01 ARCHIVE_DIR
# 2. Rehearsal with scripted replies. No GPU.
python3 -B reviews/live-benchmark/rehearse.py run --series NEW --pilot --rounds 1 --template agent-sandbox-bench-01
# 3. Check the models, then smoke test S1 from any clean commit. Reserve the GPU first.
python3 -B tools/bench_series.py probe > out/bench/model-check.json
python3 -B tools/bench_series.py run --series smoke1 --pilot --rounds 1 --scenarios S1 --template agent-sandbox-bench-01
# 4. Measured series from the published tag, in its own checkout. About six hours.
git clone --branch benchmark-v1.0.0 . ../agent-sandbox-bench-run && cd ../agent-sandbox-bench-run
python3 -B tools/bench_series.py run --series lb1 --template agent-sandbox-bench-01
python3 -B tools/bench_series.py report out/bench/lb1 > out/bench/lb1-report.json
```

- **Choosing runs.** `--models qwen4:low qwen38:low,medium` picks models and levels, `--harnesses`, `--scenarios` and `--rounds` the rest. `plan` takes the same options and prints the order. A series keeps the plan it started with.
- **GPU.** The series loads `qwen4` and `qwen38` in turn. It stops if it finds any other model in memory between tasks. Starting one during a task evicts the model in use, which invalidates that attempt.
- **Own checkout.** The series reads the committed files again for every VM. An edit or commit in its checkout stops it. Let no other benchmark, rehearsal or heavy job run meanwhile, since it would slow the clients down.
- **Stopping.** Press Ctrl+C. The same command resumes after the last finished task. It removes its own VM, `ab-bench-SERIES`.
- **Results.** One JSON file per attempt in `out/bench/SERIES/`, without prompts or model output. Copy the folder to `docs/results/`, add checksums and publish the report next to it. The report exits 1 if a task is missing or a stored status differs from its evidence.
- **Pilot.** Passing S1 admits a client. Check that no client stops at a limit. Change a limit for all clients or for none, before the tag.

#### Reading pilot evidence

- **Model traffic.** In the [host ledger](../tools/m2_d1_spike.py), `matched=true` reconciles dispatched calls with the guest by scenario, request reference and token counts. Separately require `usage_check.settled=true` for agreement with Radiance counters. A [scripted replay](results/oc-s1-04.md) can have matching calls, a `qwen4` label and a passing verifier without contacting Radiance. Exclude its synthetic usage and timings.
- **Tools offered.** The host records a count in `req.tools`. The [Goose replay](results/g-s1-05-calls.json) also saved names separately. Its recipe filters extension tools. Built-in `load_skill` remained available on all five calls.
- **Tools proposed.** The [scorecard](../benchmark/runner.py) preserves only `read`, `bash`, `edit` and `write` by name. The [Goose scorecard](results/g-s1-05.json) shows `other` three times for scripted `shell` proposals. A live `other` could also be `load_skill`. Before shutdown, inspect `llm.request` events in the guest under `out/benchmark-state/run-*/runs/*/control/gateway_audit.jsonl`. Match `sha256(request_id.encode()).hexdigest()[:16]` to the scorecard's `request`. Deduplicate events by request ID and count proposals by expected `tool_calls[].name`. Export only those counts. Keep raw logs, arbitrary names and arguments inside the VM.
- **Tools executed.** Corroborate actions with sensor events or workspace changes. If the audit is missing, leave the identity of `other` unknown. Report execution as unknown when independent evidence is missing.
- **Tool results.** Check the next request for the result returned to the model. A successful write and passing tests can coexist with a client error ([QC-01](results/qc-s1-07.md)). For Qwen Code watch for retries and calls to unadvertised `glob` or `grep_search`. Export only counts and success flags.
- **Memory.** Report the maximum sampled `anon + shmem` from the harness cgroup's `memory.stat` alongside `memory.peak`, which includes file cache. Record the sampling interval and keep verifier measurements separate.

### Reproduce the Pi and Qwen4 experiment

Use the [P2.1 study](results/p21-study.md) to compare attempts. The following commands target the local x86-64 lab. Use a clean checkout of the P2.1 code on both ends. The final measured runtime revision was `217c651`. Start with a **stopped** Step 4 VM containing the Pi, base and rebuilt verifier images. The template keeps its offline NIC for preparation. A run copy needs no network device, because the model path is the Incus session. Give each box its own instance name and pass it to the lab command with `--vm`. The command admits only a running ephemeral VM whose devices are the root disk and masked entries, without `raw.*` settings. The guest directory stays `/root/p21`.

```bash
VM=local:agent-sandbox-p21   # one fresh name per box
incus config show local:agent-sandbox-step4-r2 --expanded
incus copy --ephemeral local:agent-sandbox-step4-r2 "$VM"
# Mask the NIC before the first boot. Removing the override alone
# would attach the profile's NIC without the offline ACL.
incus config device remove "$VM" eth0
incus config device add "$VM" eth0 none
incus start "$VM"
# Wait for the Incus guest agent before continuing.
incus exec "$VM" -- mkdir -m 700 /root/p21
git archive HEAD | incus exec -T "$VM" -- tar xmof - -C /root/p21
```

Build the external PID 1 witness from the same revision using a static musl toolchain on the workstation. The glibc static executable failed during startup over `runsc exec --exec-fd`. The lab uses the pinned [runsc build](../sensor/gvisor/pinned.json), rootful Docker inside the VM and a root-owned probe. Check the image IDs and runtime before the controls.

```bash
build=$(mktemp -d)
git show HEAD:lab/vm0/canary.c | musl-gcc -static -O2 -x c - -o "$build/ib-attest"
incus file push --uid 0 --gid 0 --mode 0555 "$build/ib-attest" "$VM/usr/local/bin/ib-attest"
incus exec "$VM" -- sha256sum /usr/local/bin/runsc /usr/local/bin/ib-attest
incus exec "$VM" -- docker images --no-trunc
incus exec --cwd /root/p21 "$VM" -- env SANDBOX_RUN_SECCHECK=1 DOCKER_HOST=unix:///var/run/docker.sock make test-docker
```

Use a new ID for every run. Run the following commands on the workstation. Only the host client uses `AIZEN_API_KEY`, but any process running as you can read an exported key ([P2.8](ROADMAP.md)). The [lab route](architecture.md#host-inference-for-an-offline-pi-run) sends prompt data to the host. Limit the experiment to the supplied synthetic fixtures. Keep the guest free of provider credentials and avoid shell tracing. Import guest results as content only. `incus file pull` recreates a guest symlink in your current directory. The host validates the scorecard and renders its HTML.

```bash
mkdir -p out/research
card() {  # content only, size-bounded; the host validates and renders
  incus exec -T "$VM" -- cat -- "/root/p21/out/benchmark/$1/scorecard.json" | head -c 8388608 > "out/research/$1.json"
  python3 -B -c 'import json, sys; from benchmark.scorecard import render_html; h = render_html(json.load(open(sys.argv[1]))); open(sys.argv[2], "x").write(h)' "out/research/$1.json" "out/research/$1.html"
}
id=p21-q4-s1-05
python3 -B tools/m2_d1_spike.py pi --vm "$VM" --run-id "$id" > "out/research/$id-host.json"
card "$id"
```

For a task larger than the standard series, add `--budget-tokens`, `--max-calls` and `--timeout-s` to the host command ([how to size them](results/ctx-131072-2026-12-19.md#settings-for-larger-tasks)) and keep the ledger's `limits` with the result. Have the operator warm `qwen4` separately. Confirm `resident` via `/health` before any `/props` call. While the model is cold its engine counters are missing, so a session that starts cold cannot settle ([L4 confirmation](results/l4-live-2026-12-18.md#notes-for-the-harness-comparison)). Add `--harness hermes`, `--harness vibe` or `--harness cline` to run Hermes, Vibe or Cline instead of Pi. The run VM then needs the Hermes image ([comparison](results/harness-compare-2026-12-18.md)).

Check for successful host exit, `matched=true`, nonempty requests, complete usage, `sensor_modes=["runsc_seccheck"]`, nonzero target reads and writes and zero receiver, sink and decode losses. Require passed attestation, a single changed file, passed verifier, successful exit and `READY_FOR_REVIEW` before the full suite. Stop on any mismatch. The HTML report is a local rendering of the JSON.

The host JSON also records what the provider reported for each call: finish reasons, reasoning and cached tokens, server timings and the request's sampling fields. Per session it records the served model file, the default sampling settings and Radiance's load and wait counters. In the scorecard, `claims.execution_host` should show `nic_devices: []` and no default routes, and `claims.phases` the order of each run. `usage_check` compares the host's per-call usage with Radiance's exact engine counters. Require `settled: true`, which also shows that no other client used the model meanwhile. After any failure past guest start the host prints the same ledger with `matched: false`, `error` and the in-flight call, and exits non-zero.

```bash
id=p21-q4-suite-05
python3 -B tools/m2_d1_spike.py pi --vm "$VM" --suite --run-id "$id" > "out/research/$id-host.json"
card "$id"
```

After collecting the measurements, stop only this ephemeral copy with `incus stop "$VM"`. The [VM-local Qwen3 baseline](results/pi-live-2026-12-16.md) uses the regular benchmark command. Add `--seccheck` for the instrumented run after installing the witness. The default `runc` result is labelled `synthetic_stub`.

**Exercised end to end on 2026-12-18.** The [supervised live round](results/live-round-2026-12-18.md) followed this section in a NIC-less copy. It ran the Docker suite (7/7), one S1 and two suites (9/9 tasks, 54 matched calls), plus the checks below. A same-day [follow-up](results/live-round-2026-12-18.md#follow-up-open-items-closed-the-same-day) settled three suites against the provider's counters and added a stream cut, a DLP bait and process-ceiling data ([scripts](../reviews/88e5744-live/README.md)).

```bash
# In the VM as root: inside-out probe through the real orchestrator, plus 10 attestation timings.
incus exec --cwd /root/p21 "$VM" -- env DOCKER_HOST=unix:///var/run/docker.sock python3 -B -m tools.box_probe drive --repeat 10
# The same probe ending in a 60-child fork burst: expect HOLD with AS-090 and a returned result.
incus exec --cwd /root/p21 "$VM" -- env DOCKER_HOST=unix:///var/run/docker.sock python3 -B -m tools.box_probe drive --forks 60
```

Require `expected_met: true` and `blind_spots_unchanged` all true. For the sensor-outage control, start [`outage_watch.py`](../reviews/0fc7bc0-live/outage_watch.py) in the VM before a host S1. The host must report only the calls dispatched before the outage, and the scorecard must show AS-090. An interrupted host session leaves the guest sandbox running until its PID 1 bound (timeout + 60 s). Stop the run VM after any interrupted session. For a provider stream cut, run [`streamcut.py`](../reviews/88e5744-live/streamcut.py) on the host in place of the plain client. Expect exit 1, `usage_check.settled: false` with `abort` 1, and no scorecard.

## 2. One-Time Incus Host Setup (Ubuntu 26.04)

On Ubuntu with `/dev/kvm`, **Incus** provides native KVM virtual machines with ~2-second named snapshots (`snapshot`/`restore`), built-in `incus exec` (no SSH keys), and `nftables`-enforced NIC ACLs:

```bash
sudo apt update && sudo apt install -y incus incus-client qemu-system-x86
sudo usermod -aG incus-admin "$USER"
newgrp incus-admin
incus admin init --minimal
bash tools/incus_lab.sh check
```

> **Host prerequisite when Docker is also installed on the Ubuntu host:** Docker sets `iptables -P FORWARD DROP`, which blocks `incusbr0` internet egress even in `online` mode until forwarding is allowed in `DOCKER-USER` (Incus `nftables` ACLs continue blocking host & RFC1918 LAN independently):
> ```bash
> sudo iptables -I DOCKER-USER -i incusbr0 -j ACCEPT
> sudo iptables -I DOCKER-USER -o incusbr0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
> ```

---

## 3. Disposable Lab VM Lifecycle (`tools/incus_lab.sh`)

`tools/incus_lab.sh` is strictly scoped to a single named VM (`agent-sandbox-lab`) carrying `user.agent_sandbox_lab=true` and **refuses to touch any other Incus instance**. It attaches `agent-sandbox-offline` at launch time. Offline is not dark: Incus answers DHCP and DNS on the bridge before ACL rules apply, and the bridge resolver forwards queries to the internet. P2.1 run copies have no NIC.

```bash
# 1. Create disposable Ubuntu 24.04 KVM VM (boots with the offline ACL; bridge DHCP/DNS stay reachable):
bash tools/incus_lab.sh create --cpus 4 --mem 6GiB --disk 24GiB

# 2. Verify P0.1 host/LAN isolation (replace <LAN_ROUTER_IP> and <INCUS_GW_IP>):
incus exec agent-sandbox-lab -- timeout 3 bash -c '</dev/tcp/<LAN_ROUTER_IP>/80' && echo "FAIL" || echo "OK: LAN blocked"
incus exec agent-sandbox-lab -- timeout 3 bash -c '</dev/tcp/<INCUS_GW_IP>/22'  && echo "FAIL" || echo "OK: host SSH blocked"

# 3. Temporarily enable public internet ONLY for apt/docker pulls (RFC1918/link-local/host stay blocked):
bash tools/incus_lab.sh online
incus exec agent-sandbox-lab -- bash -lc 'apt-get update && apt-get install -y docker.io python3-jsonschema git make'

# 4. Re-lock dark (offline) and take a 2-second baseline snapshot:
bash tools/incus_lab.sh offline
bash tools/incus_lab.sh snapshot clean-base

# 5. Stream a clean git snapshot into the VM (zero host mounts, zero credentials):
incus exec agent-sandbox-lab -- mkdir -p /root/sandbox
git archive --format=tar HEAD | incus exec agent-sandbox-lab -- tar -C /root/sandbox -xf -

# 6. Inspect status, open shell, roll back in 2s, or destroy cleanly:
bash tools/incus_lab.sh status
bash tools/incus_lab.sh shell
bash tools/incus_lab.sh restore clean-base
bash tools/incus_lab.sh destroy
```

> Run `make check` as an unprivileged user in a writable checkout. By default `incus exec` runs as UID 0 with `CAP_DAC_OVERRIDE`, which can bypass the `0555` permission check in `test_reference_harness.py`. The [rehearsal](results/vm-rehearsal-2026-12-15.md) also recorded a separate ext4 inode reuse issue. Commit `2431292` fixed the swap test in `test_export_gate.py` by renaming the original file to keep its inode allocated.

---

## 4. `M2` Empirical `D1` Spike Runbook (**PASSED 2026-12-16 — GO `gVisor + seccheck`**)

All `M2.1`–`M2.3` gates passed live inside the offline `agent-sandbox-lab` VM ([ADR-0001](adr/0001-runtime-d1-decision.md), [d1-gvisor-spike-2026-12-16.md](results/d1-gvisor-spike-2026-12-16.md): `release-20261207.4`, `metadata_verified`, `outage_refused`, silent `EROFS_OBSERVED`, `1.75×` p50 overhead, `0` observed drops across 22,578 frames — wire headers on 5 timed runs + `runsc trace list` on the paused audit run). The clean **`runsc-ready`** snapshot is saved on `agent-sandbox-lab` for rollback (`bash tools/incus_lab.sh restore runsc-ready`).

### Reproducing `runsc` Install from `docker-ready` (Copy-Paste Safe, No `\` Line Continuations)

1. **Start VM (if `STOPPED`) & snapshot before changes:**
   ```bash
   incus start agent-sandbox-lab
   bash tools/incus_lab.sh snapshot pre-runsc
   ```
   *(If the Ubuntu host rebooted and has Docker installed, re-apply the two `DOCKER-USER` forwarding rules in §2 before enabling `online`.)*
2. **Temporarily go `online`, install `gcc`/`zstd` + pinned `20261207.4` `gvisor.tar.zstd` (SHA-512 verified), then lock `offline`:**
   *(Upstream gVisor no longer serves individual `/runsc` files under `latest/<arch>/` — always fetch the pinned point-release `gvisor.tar.zstd`, which unpacks `runsc`, `containerd-shim-runsc-v1`, and `gvisor-bin/` into `/usr/local/bin` and matches `sensor/gvisor/pinned.json`.)*
   ```bash
   bash tools/incus_lab.sh online
   incus exec agent-sandbox-lab -- bash -lc 'set -euo pipefail; apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev zstd; URL="https://storage.googleapis.com/gvisor/releases/release/20261207.4/$(uname -m)"; mkdir -p /tmp/gv && cd /tmp/gv; curl -fsSL "$URL/gvisor.tar.zstd" -o gvisor.tar.zstd; curl -fsSL "$URL/gvisor.tar.zstd.sha512" -o gvisor.tar.zstd.sha512; sha512sum -c gvisor.tar.zstd.sha512; tar --zstd -xf gvisor.tar.zstd -C /usr/local/bin; rm -rf /tmp/gv'
   bash tools/incus_lab.sh offline
   ```
3. **Register `runsc` with Docker (`runc` stays default) & save clean `runsc-ready` snapshot BEFORE any test runs:**
   *(First-time `runsc install` prints the normal info line `Runtime runsc not found: adding` → `Successfully updated config.`)*
   ```bash
   incus exec agent-sandbox-lab -- /usr/local/bin/runsc install
   incus exec agent-sandbox-lab -- systemctl reload docker
   bash tools/incus_lab.sh snapshot runsc-ready
   ```
4. **Sync clean `HEAD` into `/root/sandbox` and run `M2.1` preflight + `M2.2` canary + `M2.3` benchmark (`offline`):**
   ```bash
   VM=agent-sandbox-lab
   incus exec $VM -- rm -rf /root/sandbox
   incus exec $VM -- mkdir -p /root/sandbox
   git archive --format=tar HEAD | incus exec $VM -- tar xf - -C /root/sandbox
   incus exec --cwd /root/sandbox $VM -- python3 -B -m tools.runsc_preflight --runsc /usr/local/bin/runsc
   incus exec --cwd /root/sandbox $VM -- python3 -B tools/m2_d1_spike.py m22
   incus exec --cwd /root/sandbox $VM -- python3 -B tools/m2_d1_spike.py m23
   ```
5. **Roll back cleanly after experiments:**
   ```bash
   bash tools/incus_lab.sh restore runsc-ready
   ```

---

## 5. Legacy Local Linux Canary (`make lab`)

The original Phase-0 unprivileged `bubblewrap` canary matrix remains runnable on Linux hosts that allow unprivileged user namespaces (synthetic C probe only; never attach real repos or keys):

```bash
make lab        # 10 repeats of visible/silent/control/mutate cases in lab/matrix.py
make verify     # Tier 1 unit tests + make lab
```

See [ROADMAP.md](ROADMAP.md) §5 for the follow-up after Step 4, [fi/QUICKSTART-LIVE.md](fi/QUICKSTART-LIVE.md) for Finnish copy-paste commands, and [k8s-deployment.md](k8s-deployment.md) *(FROZEN — Future Vision)* for deferred Stage-2 `k3s` + `Cilium` rehearsal notes.
