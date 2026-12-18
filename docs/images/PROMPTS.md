# Architecture Visuals & Regeneration Prompts

This directory holds five architectural diagrams:
- **English raster blueprints (`01`–`03`, `.jpg`):** Generated via **Google Antigravity Nano Banana (`image-generator`)** and visually QA-checked for orthogonal routing and labels. Master regeneration prompts are preserved below.
- **Hand edits to `01` (2026-12-18):** removed the unmeasured `(0.4ms)` attestation label and corrected `Pess Rate` to `Pass Rate`. Measured pre-key attestation takes about 1 ms under runc and about 45 ms under gVisor ([measurements](../results/attest-latency-2026-12-17.md)). Small generation artifacts remain, such as `PI` for Pi and `5HA-256`.
- **Finnish vector diagrams (`04`–`05`, `.svg`):** Hand-crafted scalable SVGs ([04-ylatason-arkkitehtuuri-fi.svg](04-ylatason-arkkitehtuuri-fi.svg), [05-kerroseristys-ja-eteneminen-fi.svg](05-kerroseristys-ja-eteneminen-fi.svg)) embedded in [../fi/KAAVIOT.md](../fi/KAAVIOT.md).

---

## Prompt-Engineering Craft Notes

1. **Define explicit spatial budgets:** Dividing the canvas into named zones (`TOP BAND`, `CENTER-LEFT HERO ZONE`, `3 equal vertical columns`, `Top 62% / Bottom 38%`) prevents tangled spaghetti connectors.
2. **Enforce flat 2D orthogonal routing:** Explicitly disallowing 3D isometric clutter, cartoon art, and curved connectors yields clean editorial blueprint diagrams.
3. **Lock colors to architectural semantics:** Cyan = Lifecycle & Inference, Amber = Telemetry & Evidence Barrier, Coral-Red = Containment & Revocation, Emerald = Verified Export & Benchmarking.
4. **Inspect and refine surgically:** Always visually check arrowheads and small subtitles; apply targeted follow-up edits rather than blind full regenerations.

---

## Prompt 1 — The Invisible Box Architecture (`01-invisible-box-architecture.jpg`)

![AI Agent Sandbox — The Invisible Box Architecture](01-invisible-box-architecture.jpg)

```text
Create a high-resolution, 16:9 widescreen, enterprise software architecture diagram.

VISUAL STYLE & AESTHETICS:
- Ultra-clean modern dark-mode technical architecture diagram (inspired by Stripe, Cloudflare, and CNCF editorial architecture diagrams).
- Deep obsidian-navy background (#0B1220) with a very subtle dot-grid texture.
- Crisp 2D flat vector boxes with subtle rounded corners, clean thin 1.5px borders, high-contrast crisp geometric sans-serif typography (white headings, soft slate-blue subtitles), generous whitespace, and strictly orthogonal 90-degree routing arrows with crisp arrowheads and clear non-overlapping labels. No 3D isometric clutter, no decorative robots or cartoon art, no blurry or misspelled text.
- Title header at top-left: "AI AGENT SANDBOX — THE INVISIBLE BOX ARCHITECTURE" with subtitle "Unified Control Plane, Zero-Trust Containment & Multi-Harness Benchmarking".

EXACT SPATIAL LAYOUT (4 clean zones):
1. TOP BAND ("CONTROL PLANE — TRUSTED HOST / PLATFORM"):
   - "Policy Compiler" / "Single Source of Truth" (dashed config lines down)
   - "Sandbox Orchestrator" / "RO Import · Pre-Key Attestation"
   - "Telemetry Collector & Rules" / "SQLite WAL · AS-001..101 · 3-Schema Audit"
   - "Scoped Enforcer" (coral-red border) / "Least-Privilege · Attempt-Bound Kill"
2. CENTER-LEFT HERO ZONE (cyan dashed border, "THE INVISIBLE BOX — ISOLATED SANDBOX"):
   - "Pluggable AI Harness" with pills "AIMO" | "Hermes" | "Pi" | "Codex" / "Per-Run Virtual Key · Zero Provider Keys"
   - "Dev Toolchain (Read-Only RootFS)" / "Python · Node · Git · Pytest · Cap-Drop ALL"
   - Bottom split: "/input (Verified RO)" and "/workspace (Quota RW)"
   - Right-edge dashed badge: "K8s Mode: UID-Isolated Auth Sidecar"
3. CENTER-RIGHT ZONE (amber-gold border, "HARDENED LLM GATEWAY — SINGLE INFERENCE PIPE"):
   - 4 sub-blocks: "1. Allowlist Rebuild" | "2. Blocking DLP & Redact" | "3. Atomic Budget (SQLite/PG)" | "4. Evidence Barrier"
   - Bidirectional amber arrow to Collector: "Evidence Barrier (Pre-First-Byte)"
   - Red containment arrows from Scoped Enforcer: "1. Revoke & Cut In-Flight (<100ms)" to Gateway, "2. Detach Net & Freeze" to Sandbox, red-dashed return "Action Receipt (VERIFIED / AS-101)" to Collector
4. BOTTOM ROW:
   - Bottom-left (emerald border, "EXPORT GATE & BENCHMARKING"): "Freeze & Diff/Export Gate" -> "Independent Test Verifier" -> "Human Review & PR Export" + "Harness Trust Scorecard"
   - Bottom-right (slate border, "APPROVED BACKENDS & SIEM"): "Local AI Server (llama.cpp · vLLM · AIMO)", "Approved Cloud API (No Silent Failover)", "OTel / Prometheus / SIEM (Read-Only Sink · No Admin Authority)"
5. FOOTER LEGEND BAR: Cyan Lifecycle, Amber Telemetry/Barrier, Red Containment, Emerald Export/Benchmark.
```

---

## Prompt 2 — Causal Evidence Barrier & Fail-Closed Recovery (`02-evidence-barrier-and-containment.jpg`)

![Zero Post-Breach Steps — Evidence Barrier & Fail-Closed Recovery](02-evidence-barrier-and-containment.jpg)

```text
Create a high-resolution, 16:9 widescreen, enterprise software architecture sequence and state-flow diagram.

VISUAL STYLE & AESTHETICS:
- Ultra-clean modern dark-mode technical sequence & state-flow diagram (#0B1220 obsidian-navy dot-grid, 2D flat vector, crisp 1.5px glowing borders, orthogonal arrows, zero clutter).
- Title: "ZERO POST-BREACH STEPS — EVIDENCE BARRIER & FAIL-CLOSED RECOVERY" / subtitle "Causal Request Gating (Streaming & Non-Streaming) + 3-Schema Audit Pipeline".

TWO-PANEL LAYOUT (Top 62%, Bottom 38%):
- TOP PANEL ("1. CAUSAL GATEWAY EVIDENCE BARRIER — HOLDS RESPONSE BEFORE BYTE 1"):
  5 vertical dashed lifelines: "AI Harness (Sandbox)" | "Hardened LLM Gateway" | "Local / Cloud LLM" | "Telemetry Collector" | "Scoped Enforcer".
  Steps 1-5: POST /v1/chat/completions -> Auth+Rebuild+DLP+Budget -> Forward -> Response/First SSE Chunk -> glowing "BARRIER PAUSE — HOLD BEFORE BYTE 1" -> GET /barrier?t=t_req.
  3 outcome bands:
  - Emerald "CLEAN": ready=true (1-2 ms) -> Release Response / Stream + Settle Tokens.
  - Coral-Red "BREACH DETECTED": Collector -> Enforcer "sandbox.decision.v1 (STOP)", Enforcer -> Gateway "Revoke & Cut In-Flight (<100ms)", Enforcer -> AI Harness (spanning full width to leftmost lifeline) "Detach Net & Freeze", Enforcer -> Collector "action_receipt (VERIFIED)", Gateway -> Harness "403 sandbox_contained (Answer Withheld — 0 Extra Steps)".
  - Amber "SENSOR OUTAGE": Collector timeout (AS-090) dashed amber arrow to Gateway -> Harness "503 monitoring_unavailable (Agent Auto-Halts)".
- BOTTOM PANEL ("2. THREE-SCHEMA AUDIT RECORD & TYPED HOLD EXIT PATHS"):
  Left: sandbox.audit.v1 -> sandbox.decision.v1 -> sandbox.action_receipt.v1.
  Right: Typed HOLD Recovery branching from sandbox.decision.v1 to telemetry_gap, unclear_target, risk_change, attestation_fail + terminal pills RELEASED | REJECTED | EXPIRED.
```

---

## Prompt 3 — Two-Stage Promotion Topology (`03-two-stage-promotion-topology.jpg`)

![Two-Stage Promotion Topology — Workstation to Enterprise Kubernetes](03-two-stage-promotion-topology.jpg)

```text
Create a high-resolution, 16:9 widescreen, enterprise deployment topology diagram.

VISUAL STYLE & AESTHETICS:
- Ultra-clean modern dark-mode deployment roadmap (#0B1220 obsidian-navy dot-grid, 2D flat vector, crisp 1.5px glowing borders, sharp sans-serif text, zero clutter).
- Title: "TWO-STAGE PROMOTION TOPOLOGY — WORKSTATION TO ENTERPRISE KUBERNETES" / subtitle "Same Contracts, Gateway & Export Gate Across Safe Local Dev, Disposable KVM Lab & Corporate Cluster".

3-COLUMN PROGRESSION OVER 1 FULL-WIDTH FOUNDATION BAR:
- Column 1 (Cyan, "STAGE 1 — PERSONAL WORKSTATION"): Ubuntu 26.04 · Unarmed Safe · Zero Root; Docker Engine (Per-Run --internal /24); Any AI Harness + Ephemeral Virtual Key (AIMO · Hermes · Pi · Codex); LLM Gateway (SQLite WAL) -> Local AI (llama.cpp / vLLM / AIMO); Level 0 Observability (/proc Attestation + Gateway + Diff Gate); Outcome "Daily Dev & Harness Trust Scorecard".
- Arrow "Kernel & Runtime Spike" ->
- Column 2 (Violet, "STAGE 1.5 — DISPOSABLE KVM LAB VM"): Incus / QEMU (/dev/kvm) · 2s Snapshots; Isolated Ubuntu KVM Guest; Pinned gVisor (runsc) + seccheck Sink; Optional Cgroup-Scoped eBPF; Single-Node k3s + Cilium Rehearsal; Decision "Empirical D1 Gate: gVisor vs Kata / MicroVM".
- Arrow "Promote Validated Stack" ->
- Column 3 (Emerald, "STAGE 2 — ENTERPRISE KUBERNETES"): Corporate Closed Cluster · AI Software Factory; Dedicated Tainted Sandbox Node Pool (RuntimeClass: gVisor / MicroVM); Per-Attempt Job + RWOP PVC (Optional UID-Isolated Auth Sidecar JWT); Cilium NetPolicy + HostFirewall + Hubble; HA Gateway (2+ Replicas · Postgres · TokenReview) -> Corporate GPU AI Server + OTel -> SIEM; Outcome "Human-Approved PR to Corporate Git".
- Bottom Foundation Bar (Amber, "SHARED PORTABLE CORE (IDENTICAL ACROSS ALL STAGES)"): Policy Compiler | 3 Audit Schemas (v1) | Hardened LLM Gateway | O_NOFOLLOW Diff/Export Gate | Harness Benchmark Suite.
```
