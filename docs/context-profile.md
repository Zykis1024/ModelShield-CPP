# CPU prefill and decode profile

Reproduce from the repository root with the pinned inference build and model.
The first command needs no weights. The second measures a new run.

```sh
python3 -I benchmarks/context_profile.py experiments/phase-25/cpu.json
python3 -I benchmarks/context_profile.py build/new.json --measure build/inference/modelshield-infer
```

Four rotated orders balance process position. Each process loads the same raw
handle, warms up both prompts, then measures each once with a fresh context.
The 32 [observations](../experiments/phase-25/cpu.json) contain hashes, timings
and counters. All configurations produced matching text per prompt. No GPU
backend was enabled. Four observations per cell describe this macOS ARM64 run
only. Process peak RSS includes weights and earlier requests.

| Input tokens | Change from 4 threads, batch 512, ctx 512 | Median prefill ms | First token ms | Decode tokens/s | Peak MiB |
|---:|---|---:|---:|---:|---:|
|16|baseline|42.27|44.51|167.32|552.45|
|16|1 thread|127.51|129.39|90.18|552.61|
|16|batch 32|42.32|44.57|167.88|536.98|
|16|ctx 4096|42.46|46.96|167.53|594.73|
|235|baseline|587.65|589.85|159.80|552.61|
|235|1 thread|1867.70|1869.65|84.18|552.79|
|235|batch 32|628.10|630.25|160.22|537.10|
|235|ctx 4096|590.00|594.62|160.19|594.90|

The [adapter](../inference/engine.cpp) reads actual batch, microbatch and
context capacities from llama.cpp. The 235-token input takes eight prefill
calls at batch 32 and one at 512. Smaller batches saved about 15 MiB here
and delayed the first token by 40 ms. Increasing context to 4096 consumed
about 42 MiB more with similar decode throughput. Keep defaults until a
deployment-specific memory and latency target justifies a change.

The first token is sampled from prefill logits. For length-limited output of
16 tokens, only 15 later evaluations are timed for decode. With fresh KV
starting at position −1, the last stored position must be prompt length + 14.
Replay checks these identities, input order, model identity, actual capacities
and output agreement without hardware-specific speed cutoffs.
