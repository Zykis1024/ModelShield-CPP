# Paired encrypted load measurements

[Observations](../experiments/phase-22/apple-arm64.json) · [Runner](../benchmarks/load_compare.py)

The baseline is `522973b` and the candidate is the Phase 22 change. Both used
the inference Release preset on the same Apple M5 CPU, macOS ARM64, with the
locked Qwen2.5 0.5B Q4_K_M weights, a 1024-token context, four threads and
16 output tokens. Build hashes and 64 measured rows are in the observations.

| Workload | Baseline median | Candidate median | Median paired change |
| --- | ---: | ---: | ---: |
| 1 MiB verification | 7.48 ms | 6.06 ms | −20.74% |
| 32 MiB + 1 B verification | 105.11 ms | 58.20 ms | −44.60% |
| 128 MiB verification | 410.54 ms | 221.32 ms | −46.10% |
| 491,400,032 B GGUF stream | 1600.77 ms | 912.16 ms | −43.06% |
| GGUF engine load | 196.41 ms | 195.37 ms | −0.84% |
| GGUF process start to ready | 1812.58 ms | 1120.04 ms | −38.10% |
| Peak process RSS through generation | 542.82 MiB | 542.94 MiB | +0.02% |

The stream hashes the exact same bytes using the OpenSSL EVP SHA-256 provider
already used for plain packages. The reader uses its fixed wire buffer without
a second libc input buffer. Secretstream authentication, associated data,
per-block tags, final tag, EOF, digest, version and trust checks are unchanged.
Streaming still uses one 64 KiB plaintext block and one 64 KiB + 17 B
ciphertext block. The observed RSS difference is negligible. Scratch storage
still scales with payload size. No mmap path is introduced for untrusted bytes.

Each size uses one baseline-generated package and ephemeral keys. Both builds
read the same bytes. Synthetic verification includes starting the CLI but
does not run inference. The real case starts a fresh process and checks answer
digests. After one warmup per executable per size, eight pairs alternate
execution order. The last column is the median of within-pair percentage changes.
This is a warm filesystem experiment. It does not isolate provider and buffering
effects or establish cold-disk, GPU or other platform performance.

## Reproduce

Build the same inference preset on both revisions and supply the directory
containing the earlier CLI and inference executable. Use the locked model
from [the inference guide](guide.md). Run on an otherwise idle host.

```sh
python3 -I tools/prepare_inference.py --model
cmake --preset inference -DMODELSHIELD_REAL_TESTS=ON
cmake --build --preset inference --parallel 4
python3 -I benchmarks/load_compare.py --baseline "$BASELINE_BUILD" --rounds 8 --output build/load.json
python3 -I benchmarks/load_compare.py --replay experiments/phase-22/apple-arm64.json
```

Replay checks paired order, sample counts, positive finite metrics, model
identity, equal completion digests and summary arithmetic. It does not
authenticate who ran a benchmark. CI tests output consistency and malformed
measurements without imposing hardware-specific speed thresholds.
