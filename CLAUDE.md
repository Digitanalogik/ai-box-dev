# Claude Code — Project Instructions (AI Agent Sandbox)

This repository uses [AGENTS.md](AGENTS.md) as the single source of truth for all four AI developers (Antigravity, Claude Code, Codex, and Cline/Qwen).

## Mandatory Startup Sequence
1. Read [AGENTS.md](AGENTS.md), [SECURITY.md](SECURITY.md), and [docs/README.md](docs/README.md) (read **only** `ACTIVE` docs needed for your slice; skip `docs/archive/`, `docs/fi/`, and frozen Stage-2 paths).
2. Verify your exact worktree and branch before editing anything:
   ```bash
   git rev-parse --show-toplevel && git branch --show-current && git status --short --branch
   ```
3. Confirm your assigned slice scope and target paths in [docs/ROADMAP.md](docs/ROADMAP.md#56-tagged-harness-benchmark) §5.6 (see [docs/TEAM.md](docs/TEAM.md) for team workflow).

## Claude Code Role & Credit Hygiene
- Follow [Offline contracts](AGENTS.md#offline-contracts) for handoff and integration.
- **Current priority:** The first tagged benchmark (LB1) is published. Take new work from the open M3 rows in [docs/ROADMAP.md](docs/ROADMAP.md#56-tagged-harness-benchmark) and follow [the protocol](docs/harness-benchmark.md#tagged-comparison).
- **Primary strength:** High-leverage systems & security implementation (gateway, runtime attestation, `seccheck` receiver, `O_NOFOLLOW` export gate, kernel/runtime debugging) and deep peer review.
- **Anti-Yak-Shaving Rule (`AGENTS.md` §4):** Respect the Stage-2 freeze, keep slices focused and justify any net product diff over `500 LOC` in the handoff (soft limit, `AGENTS.md` §4 #2), never build offline simulators not tied to an open item in [docs/ROADMAP.md](docs/ROADMAP.md#56-tagged-harness-benchmark) §5.6, and provide unmocked proof before handoff.
- **Cross-Model Review Rule:** Do not self-approve security-critical merges; prepare a concise handoff (per `.agents/skills/slice-handoff/SKILL.md`) for cross-model adversarial review and owner (Tatu) integration.
