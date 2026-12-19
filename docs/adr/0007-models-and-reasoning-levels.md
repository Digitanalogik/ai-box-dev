# ADR-0007 — Compare two models, with the thinking level as a parameter

- **Date** 2026-12-19
- **Status** Accepted by Tatu. Extends [ADR-0006](0006-cold-cache-series.md): the series now covers 240 tasks and each task loads its model once. The alternating start marked † is Claude's addition. Publishing the benchmark tag accepts it.

## Why

The main question is whether the clients rank the same with another model. Running both models in one series keeps the VM, images, limits and evening the same. Swapping the model already empties the prompt cache, so the extra model replaces the dummy request.

## Decision

1. **Models are a list.** Each entry has one or more thinking levels: `--models qwen4:low,high qwen38:low,medium,xhigh`. One model is enough. [`MODELS`](../../tools/m2_d1_spike.py) lists what the service accepts: `qwen4` low, high and xhigh, `qwen38` low, medium and xhigh. A new model is one line there.
2. **The tagged series uses `low` for both models.** Runs without thinking are left out.
3. **Order.** Every client runs each task with each model in turn, in the same VM: `qwen4` S1 → `qwen38` S1 → `qwen4` S2 and so on. The second round starts with `qwen38`†, so neither model is always first.
   8 clients × S1–S5 × 2 models × 3 rounds = 240 tasks.
4. **The host sets the level.** The relay adds `reasoning_effort` to every request, like temperature 0, and overrides a client's own value. Clients cannot see or change it. The ledger records it per call.
5. **One reply may take 300 seconds** instead of 115, for both models. The gateway waits 330 seconds on this route, so the host's limit decides. Task limits stay as they are: 600 s for S1–S4 and 1,800 s for S5.

## Reading the results

- Compare clients within one model and level, then check whether their order holds with the other model.
- Between models, compare passed tests, time and number of calls. The comparison leaves token counts out, because two models can split the same text differently.
- The result covers these two quantized files on this workstation, not the models in general. `low` is each model's own lowest thinking level. It does not mean an equal amount of thinking.
- S1–S4 are easy. A difference in quality is most likely to show in S5.

## Consequences

Pilots p1 and p2 ran `qwen4` at the service's default level and stay separate from the tagged series. Harder tasks (S6–S10) are ideas for later and need their own decision.
