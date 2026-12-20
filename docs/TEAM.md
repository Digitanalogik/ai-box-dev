# AI Lead Developer Playbook — 4-Developer Multi-Agent Operating Model

This playbook defines the engineering workflow used to coordinate **four specialized AI developers** under one human **AI Lead / Release Authority (Tatu)**, incorporating the post-audit **Reality-Reset guardrails** (`AGENTS.md` §4).

---

## 1. The 5-Person Team (1 Human Lead + 4 Specialized AI Developers)

Assign work by verified strength rather than treating frontier models as interchangeable generalists:

| Team Member | Tooling & Rule Auto-Load | Assigned Role | Best Used For | Guardrail |
|---|---|---|---|---|
| **Tatu (Human)** | Terminal / IDE / `master` | **AI Lead & Release Authority** | Architecture sign-off, slice assignment, diff review, `--no-ff` merges (`GO!`), ADR tie-breakers, live VM runs | Never delegates `master` merge authority or security sign-off blindly |
| **Gemini 4 Neon** | Google Antigravity (`AGENTS.md` + `.agents/skills/`) | **Principal Architect & Integrator** | Cross-subsystem architecture, integration glue, core Python modules, docs, Nano Banana visuals, `GO!` integration | Security-critical PRs still require cross-model review |
| **Claude Opus 5.5** | Claude Code (`CLAUDE.md` → `AGENTS.md`) | **Systems & Security Implementer** | High-leverage core implementation (Gateway, Attestation, `seccheck` receiver, runtime debugging) & deep peer review | Preserve credits for high-leverage systems code — never mock spirals |
| **ChatGPT 6.3 Astra** | OpenAI Codex (`AGENTS.md` + `.agents/skills/`) | **Adversarial Security Auditor & Contract Engineer** | Threat-model PR reviews, boundary/race/SSRF/budget exploits, JSON Schemas, concise `<=150 LOC` reproducers | Solo-PoC proportionality filter; max 2 review rounds |
| **Qwen4-35B-A3B** | VSCode / Cline (`.clinerules/01-project.md` → `AGENTS.md`) | **Scoped Feature & Tooling Developer** | Well-specified modules with strict file ownership (Export Gate, CLI, benchmark fixtures, unit tests) | Explicit target paths in `ROADMAP.md` §5.6, concrete tests, mandatory peer review |

---

## 2. Zero-Boilerplate Rule & Skill Auto-Discovery

Every AI tool automatically loads the same project constitution and skills:

```text
AGENTS.md                            # Canonical rules, I1–I10 invariants & §4 Reality-Reset (Codex & Antigravity)
├── CLAUDE.md                        # Thin pointer -> AGENTS.md + docs/README.md (Claude Code)
├── .clinerules/01-project.md        # Thin pointer -> AGENTS.md + docs/README.md (VSCode / Cline)
└── .agents/skills/
    ├── security-review/SKILL.md     # Cross-model adversarial cybersecurity review rubric
    ├── slice-handoff/SKILL.md       # Pre-handoff checklist & structured report format
    └── slice-integrate/SKILL.md     # Owner-authorized "GO!" merge, cleanup & ROADMAP update
```

Always check [README.md](README.md) (`docs/README.md`) first and read **only** `ACTIVE` docs needed for the assigned slice.

---

## 3. Reality-Reset Cadence (2-Agent Default Loop)

Post-audit Standing Orders (`AGENTS.md` §4) replace 4-model fan-out with a lean, high-velocity loop:

### Step 1 · Scope One Focused Slice (Justify if `> 500 LOC`)
The first tagged CLI benchmark (LB1) is published and Stage 1 stays open for follow-up work. Claude remains a developer and reviewer while Claude Code is deferred as a benchmark subject. Every slice must address an M3 task in [ROADMAP.md](ROADMAP.md#56-tagged-harness-benchmark) §5.6 or fix a bug observed in a live VM run, and name the exact live run it unblocks. Frozen Stage-2 paths (`k8s/`, `gateway/{stage2,postgres_store,auth_sidecar,token_review}.py`) are strictly off-limits.

### Step 2 · Create Sibling Worktree Off Green `master`
```bash
python3 -B tools/wt.py create <slice>   # -> ../agent-sandbox-poc-<slice> (feat/<slice>)
python3 -B tools/wt.py list
```

### Step 3 · Implement & Produce Unmocked Proof (Builder)
- Edit only assigned paths inside `../agent-sandbox-poc-<slice>`.
- Run `make check` (about 5 seconds), targeted tests, and at least one concise (`<=50 LOC`) **unmocked** cross-module smoke test (or `make test-docker` / live VM command).
- Stage files explicitly (`git add -- <files>`), check `git diff --cached --check`, commit cleanly, and hand off per `.agents/skills/slice-handoff/SKILL.md`.
- Review may start locally with CI pending. After publication the builder reports the branch run per [Offline contracts](../AGENTS.md#offline-contracts).

### Step 4 · Single Cross-Model Adversarial Review (`Author != Reviewer`)
Point one different model at the worktree in read-only audit mode using `.agents/skills/security-review/SKILL.md`:
- Only `CRITICAL` and `HIGH` findings matching the **Solo-PoC Proportionality Filter** block merge.
- Reviewer executes and pastes its own unmocked proof / reproducer (`<=150 LOC` for blocking findings).
- Maximum **1 fix commit (2 review rounds)**; escalate any remaining disagreement directly to Tatu for a binding decision.

### Step 5 · Owner-Authorized Integration (`GO!`)
After `APPROVE` (or owner decision on `ESCALATE_TO_OWNER`) and Tatu's `GO!`, run `.agents/skills/slice-integrate/SKILL.md` on `master`:
```bash
BASE="$(git merge-base master feat/<slice>)"
python3 -B tools/wt.py check <slice> --base "$BASE"
git merge --no-ff -m "[<Scope>] Merge <summary>" feat/<slice>
python3 -B tools/wt.py remove <slice>
```
Update [ROADMAP.md](ROADMAP.md) (plus any affected active docs and recorded M3 follow-ups — historical [SPRINT.md](archive/m1-sprint/SPRINT.md) stays frozen), run `make check`, commit cleanly, and run the authorized `git push origin master`. The integrator verifies [Offline contracts](../AGENTS.md#offline-contracts) on the final pushed commit before reporting completion.
