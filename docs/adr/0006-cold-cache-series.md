# ADR-0006 — Empty the prompt cache before every benchmark task

- **Date** 2026-12-19
- **Status** Cache reset and identical limits requested by Tatu. The numbers marked † are Claude's proposal. Publishing the benchmark tag accepts them. Extended by [ADR-0007](0007-models-and-reasoning-levels.md), which replaces the number of tasks and the limits below. Amends the run order in the [protocol](../harness-benchmark.md#balanced-run-order) and one Vibe setting under [ADR-0005](0005-common-chat-output-limit.md).

## Why

Radiance keeps prompt prefixes between sessions. In the [Pi and Hermes study](../results/harness-compare-2026-12-18.md) Hermes reused its prefix across intervening Pi runs, so a task's cost depended on what ran before it. The planned remedy was a balanced order over eight rounds, 320 tasks.
Radiance holds one model at a time on this workstation. Loading another model evicts `qwen4` and its cache. In the [probe](../results/lb-setup-2026-12-19.md#cache-reset) a repeated 9,719-token prompt reused 8,192 tokens, and none after a swap.

## Decision

1. Before **every task**, send "hello" to `qwen38` and then to `qwen4`. Continue only if each is the sole model in memory and `qwen4` was loaded exactly once. A task counts only if its first call reports zero cached tokens. Reuse inside a task is the client's own and is measured.
2. Never evict any other model. Finding one stops the series, because someone is using the GPU. The series resumes later.
3. Every task is its own session. Each client gets a fresh NIC-less VM per round, and its image is read into the page cache first, without starting the client.
4. Run **three rounds**†: 8 clients × S1–S5 × 3 = 120 tasks. Client order follows the first three rows of the Williams design. The reset removes the known carry-over, so the full eight rounds are optional.
5. Same limits for all clients: 131,072 tokens of context, 32,000 output tokens per call, temperature 0, top_p 1, no reasoning option, 512 MiB, 2 CPUs, 32 processes, 128 host tasks and a 64 MiB `/tmp`.
   S1–S4 keep 200,000 tokens, 32 calls and 600 s. S5 gets 2,000,000 tokens, 100 calls and 1,800 s†.
6. Vibe starts its automatic summary at **99,072** tokens instead of 107,072†. It caps output at the window minus the summary start, so the old value sent 24,000 instead of 32,000.

## Consequences

A reset takes about 12 s, or 25 minutes for 120 tasks. Every task starts cold, so clients with long prompts pay for them in every task. An interactive user with a warm cache would see a smaller difference.
Three runs at temperature 0 show stability on one input. They do not support confidence intervals for capability.
[tools/bench_series.py](../../tools/bench_series.py) implements these rules, and a measured series refuses to start without a `benchmark-vX.Y.Z` tag.
