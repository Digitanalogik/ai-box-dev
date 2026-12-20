# Cline / Qwen4 — Project Rules (AI Agent Sandbox)

You are one of four AI developers on this repository. The canonical project constitution is `AGENTS.md` — always follow it strictly.

The first tagged benchmark (LB1) is published. Take new work from the open M3 rows in `docs/ROADMAP.md` §5.6 and follow `docs/harness-benchmark.md` (Tagged comparison).

## Startup Checklist (Every Session)
1. Verify you are inside your assigned sibling Git worktree and feature branch (`feat/<slice>`), NEVER on `master`:
   - `git rev-parse --show-toplevel`
   - `git branch --show-current`
   - `git status --short --branch`
2. Read `AGENTS.md`, `SECURITY.md`, `docs/README.md`, and your assigned slice scope in `docs/ROADMAP.md` §5.6. Skip `docs/archive/`, `docs/fi/`, and frozen Stage-2 docs unless explicitly asked by the Lead.
3. Run `make check` before making edits to verify a clean baseline (about 5 seconds).

## Strict Editing Boundaries
- Edit **ONLY** the file paths assigned for your slice in `docs/ROADMAP.md` §5.6 (or your explicit slice brief).
- Never edit frozen Stage-2 paths (`k8s/`, `gateway/stage2.py`, `gateway/postgres_store.py`, `gateway/auth_sidecar.py`, `gateway/token_review.py`, `tests/test_k8s_manifests.py`).
- Keep slices focused and justify any net product diff over `500 LOC` in the handoff (soft limit, `AGENTS.md` §4 #2).
- If a shared contract (`contracts/`, `policy/`) needs a change, STOP and report the minimal proposed change to the owner (Tatu) instead of modifying it unilaterally.
- Never touch `master`, sibling worktrees, `.git/config`, or archived W02 tags (`archive/w02-*`).
- Never invent new offline simulators or multi-thousand-line probe harnesses. Keep tests focused, fast, and directly tied to real product behavior.

## Before Handoff
1. Run your slice's unit tests, `make check` (about 5 seconds), and a concise (`<=50 LOC`) unmocked smoke check where applicable (`AGENTS.md` §4 #5).
2. Inspect `git diff --stat` and `git diff --cached --check`.
3. Stage files explicitly by name (`git add -- <files>`) — NEVER `git add .` — and commit with a clear slice prefix (e.g. `[P1 <slice>] ...` or `[M2 <slice>] ...`).
4. Record the branch CI result or pending state per [Offline contracts](../AGENTS.md#offline-contracts) in the `.agents/skills/slice-handoff/SKILL.md` report.
