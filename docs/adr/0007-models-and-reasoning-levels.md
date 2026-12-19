# ADR-0007 — Compare two models at every thinking level

- **Date** 2026-12-19
- **Status** Requested by Tatu. Points marked † are Claude's additions. Publishing the benchmark tag accepts them. Amends the number of tasks and the limits in [ADR-0006](0006-cold-cache-series.md) and the standard task limits in [ADR-0005](0005-common-chat-output-limit.md).

## Why

The main question is whether the clients rank the same with another model or thinking level. One series keeps the VM, images and limits the same. Swapping the model also empties the prompt cache, so the second model replaces the dummy request.
The level must be set. Without it, Radiance ran `qwen4` like its `high` and `qwen38` like its `xhigh`. One puzzle took 555 and 6,555 reasoning tokens ([model check](../results/lb-model-check.json)).

## Decision

1. **Models are a list, each with a list of thinking levels**: `--models qwen4:low qwen38:low,medium`. One model with one level is enough. [`MODELS`](../../tools/m2_d1_spike.py) holds what the service accepts. A new model is one line there.
2. **The default is the full matrix**: `qwen4` low, high and xhigh, `qwen38` low, medium and xhigh. Runs without thinking are left out.
3. **Order.** Every client runs each task with all six pairs in the same VM before the next task: qwen4-low → qwen38-low → qwen4-high → qwen38-medium → qwen4-xhigh → qwen38-xhigh. The models alternate, so each task needs one load. Each round starts one pair later†.
   8 clients × S1–S5 × 6 pairs = 240 tasks per round, 720 in three rounds.
4. **The host sets the level.** The relay adds `reasoning_effort` to every request and overrides a client's own value, as it does for temperature. The ledger records it per call.
5. **A reply may take 300 seconds** instead of 115. The gateway waits 330 seconds on this route, so the host's limit decides.
6. **One wide set of task limits for everything**†: 2,000,000 tokens, 100 calls and 3,600 s, also for S1–S4. The limits stop a runaway. They should not decide a result because a level is slow.

## Reading the results

- Compare clients within one model and level, then check whether their order holds for the others.
- Between models, compare passed tests, time and number of calls. The comparison leaves token counts out, because the models split the same text differently.
- A level is not an amount. `low` is each model's own lowest thinking level.
- The result covers these two quantized files on this workstation, not the models in general.
- S1–S4 are easy. A difference in quality is most likely to show in S5.

## Consequences

Pilots p1 and p2 ran `qwen4` at the service's default level and stay separate. Harder tasks (S6–S10) are ideas for later and need their own decision.
