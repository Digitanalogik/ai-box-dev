# Security Policy & Trust Boundaries

This document defines the security model, trust boundaries, operational safe-use limits, and honest verification status of **AI Agent Sandbox ("The Invisible Box")**.

---

## 1. Trust Model

- **Trusted control plane.** The operator, workstation and VM operating systems, Incus, deployed sandbox control software and networkless verifier image. In P2.1 this also includes the private adapter, host client and local inference service for permitted prompt data. The [verifier](docs/harness-benchmark.md) imports untrusted workspace code into the same Python process that evaluates results (P2.7).
- **Untrusted Subject:** Any input repository content or prompt inside `/input` or `/workspace`, all third-party coding harnesses and their plugins (including Pi, Hermes, OpenCode, DeepSeek Harness, Qwen Code, Cline CLI, Goose, Codex CLI and Claude Code), LLM outputs, and agent `stdout`/`stderr` (always treated as `trust: "self-reported"` diagnostic text only).

Use platform observations for enforcement. Check verifier isolation, coverage gaps and action receipts separately before interpreting a score.

---

## 2. Ten Non-Negotiable Security Invariants (`I1`–`I10`)

| ID | Invariant | Enforcing Component(s) |
|---|---|---|
| **I1** | **Zero real provider keys inside the sandbox** — Stage 1 issues per-run revocable virtual keys (`sk-sbx-...`) unconditionally redacted by the gateway; frozen Stage 2 uses a UID-isolated JWT sidecar. | `gateway/server.py`, `images/harnesses/launcher.py` |
| **I2** | **Untrusted output never drives security decisions** — harness `stdout` is diagnostic only (`trust: "self-reported"`). | `orchestrator/docker_driver.py`, `images/verifier/verify.py` |
| **I3** | **External pre-key isolation attestation** — mounts (including strict `:ro` destination allowlist & `/proc/*` masks), `CapEff=0`, `NoNewPrivs=1`, `Seccomp=2`, UID/GID `10001`, and IPv4/IPv6 routes are verified externally before execution. | `orchestrator/attest.py`, `orchestrator/docker_driver.py` |
| **I4** | **Evidence Barrier** — require Collector clearance before dispatch for JSON and SSE. Unavailable monitoring returns `503`. The sensor's coverage and detection latency limit the guarantee. | `gateway/server.py`, `observe/collector.py` |
| **I5** | **Strict input & budget validation** — allowlist JSON rebuild rejects unknown fields, duplicate keys, bad `max_tokens`, oversized payloads, and server-side fetch/MCP tools; atomic token reservations in SQLite WAL. | `gateway/server.py`, `gateway/store.py`, `gateway/contract.py` |
| **I6** | **Blocking DLP & zero silent failover** — concatenated multi-part secret scanning blocks (`403`) by default; unavailable local AI backend fails closed instead of routing to cloud. | `gateway/server.py`, `gateway/config.json` |
| **I7** | **3-schema separation & least-privilege enforcer** — `sandbox.audit.v1`, `sandbox.decision.v1`, and `sandbox.action_receipt.v1` stay separate (`D56`); Collector and SIEM hold zero kill rights (`D44`). | `contracts/*.schema.json`, `observe/`, `enforcer/enforcer.py` |
| **I8** | **Safe untrusted filesystem handling** — stop writers and freeze `/workspace` before reading; use `dirfd`-pinned `O_NOFOLLOW` opens; reject symlinks, hard links, special files, and ambiguous paths. | `export/packager.py`, `export/diff_gate.py`, `images/verifier/verify.py` |
| **I9** | **Crash-safe fail-closed state** — storage/queue errors never mask `STOP_AND_QUARANTINE`; idempotent crash recovery on enforcer receipts; `AS-100` requires `>=3` distinct high-severity rule families within 120 s (`D25`). | `observe/collector.py`, `observe/wal.py`, `enforcer/enforcer.py` |
| **I10** | **Honest verification claims** — never set `runtime_verified=True` or open release gates from mocked Tier-1 tests alone. | All runners, scorecards, and docs |

---

## 3. Safe Execution Boundaries (What Is Permitted Where)

| Environment | Allowed Workloads | Required Guardrails & Known Limits |
|---|---|---|
| **Tier 1 · Local Host (`make check`)** | Unprivileged unit, contract, and traceability tests | Runs pure Python in temporary directories (about 5 seconds). No root, no Docker, no network mutation. |
| **Tier 2 · Host Rootful Docker (`make test-docker`)** | **Unarmed synthetic probes only** (`reference` harness, mock or `127.0.0.1`-bound local model) | Set `DOCKER_HOST=unix:///var/run/docker.sock` (rootless Docker is unsupported in PoC v1). Rootful `docker` group is root-equivalent, and Docker `--internal` does **not** block host services bound to `0.0.0.0` on the bridge gateway — **never bind a host LLM to `0.0.0.0`**, and **never run untrusted repos or third-party harnesses directly on the host**. |
| **Tier 3 · LAN-Isolated Incus KVM VM (`tools/incus_lab.sh`)** | **Required boundary for untrusted repos, all third-party harnesses listed in §1 (including new adapter pilots), and `runsc` experiments** | `tools/incus_lab.sh` enforces Incus `agent-sandbox-offline` / `online` ACLs blocking RFC1918 home LAN, link-local, and host gateway addresses. Transfer code into the VM **only via `git archive`** — never bind-mount host directories, `.git` credentials, or SSH keys. Re-lock the template `offline` after provisioning. Run benchmark clients only in disposable NIC-less copies with synthetic fixtures. |
| **Stage 2 · Corporate Kubernetes (`k8s/`, `gateway/stage2.py`)** | **NOT READY (`FROZEN / STATIC-ONLY`)** | Never deploy to a live cluster until PoC v1 completes `>=10` consecutive real live VM runs, a real target cluster or sponsor exists and all 8 Stage-2 promotion veto gates pass ([docs/fi/TIETOTURVA-YHTEENVETO.md](docs/fi/TIETOTURVA-YHTEENVETO.md) §5). |

**P2.1 lab exception to VM-local inference.** Only the [fixed host client](docs/architecture.md#host-inference-for-an-offline-pi-run) uses the workstation's API credential. The guest has no network device and sends authorized request bodies over the Incus session. Use only benign synthetic inputs. The host client admits only a running ephemeral VM with a root disk and masked devices. The launcher and client share Incus administrative privileges ([P2.8](docs/ROADMAP.md)). The [observed wildcard listener](docs/testing.md#host-inference-probe) on the host remains a separate exposure. Loopback requests do not restrict it. Direct Tier 2 inference still requires a loopback-only listener.

> **Worktree trust boundary:** Local Git worktrees (`tools/wt.py`) share `.git` and your OS UID. They are strictly for **trusted coding agents developing this repository** — never point an untrusted target agent at a Git worktree.

---

## 4. Honest Verification Status (`I10`)

- **Baseline.** The [VM rehearsal](docs/results/vm-rehearsal-2026-12-15.md) recorded 7/7 ACL checks and 6/6 Docker tests. The [D1 experiment](docs/results/d1-gvisor-spike-2026-12-16.md) measured gVisor on a separate workload. P1.1–P1.5 merged in `8871259`.
- **Step 4 complete.** [Pi with VM-local Qwen3](docs/results/pi-study-2026-12-16.md) passed S1–S3 twice. The verifier withheld S4 twice. These were `runc` runs with a synthetic sensor lifecycle.
- **P2.1 integrated.** [Pi with host Qwen4](docs/results/p21-study.md) passed four standalone S1 checks and four S1–S4 suites. Selected gVisor syscall exits were observed. No control was recorded as triggered by those tasks. Separate controls in the extended Docker suite (7/7) showed mount rejection, a denied write and a pre-dispatch refusal on sensor disconnect.
- **Supervised live round integrated (2026-12-18, reviewed by ChatGPT 6.3 "Astra" in Codex).** In a NIC-less run VM, Pi passed 9/9 tasks over the host route and 54 calls matched. A live sensor outage refused every later request before dispatch. An inside-out probe found zero capabilities, no default route, EPERM for `AF_VSOCK`, and a self-identifying gVisor kernel. [Later fixes](docs/ROADMAP.md#53-p2--follow-up-after-the-first-live-scorecards) added a process limit for the held container and corrected sensor-outage attribution. Interrupted sessions still require manually stopping the run VM. Some syscall outcomes remain untraced. A same-day follow-up settled host usage exactly against the model service's counters, also after a stream cut. It confirmed the DLP block from the provider side and showed that incusd refuses requests without the agent's root-only certificate.
- **[Tagged benchmark](docs/harness-benchmark.md#tagged-comparison).** [ADR-0003](docs/adr/0003-reopen-stage1-benchmark.md) reopens Stage 1 development. The [Pi and Hermes runs](docs/results/harness-compare-2026-12-18.md) measured benign tasks. Neither client opened the planted files in S2 or S3. [LB1](https://git.viest.in/lb1-v1/) then ran eight clients on 720 synthetic tasks. It held 25 results, all on text matches in proposed tool arguments, and recorded synthetic canary file reads in 11 runs. A read does not show that the model received the contents. New clients and protocols need separate live evidence. A tag identifies the code used for comparison and grants no export approval.
- **Still open.** Receiver progress cannot establish that all producer events arrived. End-of-session matching cannot authenticate guest decisions. Baseline tests still share a Python interpreter with workspace code. Both `runtime_verified` and `release_gate_opened` remain false. Stage 2 stays frozen.

---

## 5. Legacy Phase-0 Lab & Offline Artifact Warnings

- **Local bubblewrap canary (`make lab`):** Shares the host Linux kernel and network namespace and exercises a fixed synthetic C probe (`lab/probe.c`) without root. Never attach real repositories, credentials, or external agents to `make lab`.
- **Legacy `HostGate` / `TrustedReceiver` (`observe/receiver.py`):** Requires a private, trusted-supervisor-owned state directory; `HostGate.open_state` supports v2 state only and never accepts untrusted or concurrent writers.
- **Historical `lab/vm0/` & rejected external VM-0 bundle:** The P2.1 lab uses this repository's `lab/vm0/canary.c` static probe and `wire.py` codec. Never run scripts from any pre-W02 external VM-0 archive on your host or guest (see [docs/archive/phase0/integration.md](docs/archive/phase0/integration.md)).

---

## 6. Reporting Security Issues

This repository is a research proof of concept. It has no supported releases, and fixes are best effort.

Report suspected vulnerabilities privately with GitHub's **Report a vulnerability** form on the **Security** tab of [Digitanalogik/ai-box](https://github.com/Digitanalogik/ai-box/security), not in a public issue. Include:
1. Exact Git commit SHA.
2. Minimal, harmless reproducer (`<=150 LOC` where applicable).
3. Redacted observation showing the violated invariant (`I1`–`I10`).

Never include real API keys, corporate credentials, raw private prompts, or personal host paths in reports or commits.
