# CPU model scale experiment

Use Python 3.11+ and a prepared Release inference build. The lock lists
the upstream revisions, file sizes and SHA-256 values. The 7B input
requires the merger from the same pinned llama.cpp source. The CPU
measurements use temporary keys, four threads and a 1,024-token context.

```sh
cmake -S build/inference/_deps/llama_cpp-src -B build/merge -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DLLAMA_BUILD_TOOLS=ON -DLLAMA_BUILD_TESTS=OFF \
  -DLLAMA_BUILD_SERVER=OFF -DLLAMA_OPENSSL=OFF -DGGML_NATIVE=OFF \
  -DGGML_METAL=OFF -DGGML_BLAS=OFF -DGGML_OPENMP=OFF -DGGML_CCACHE=OFF
cmake --build build/merge --target llama-gguf-split --parallel 4
python3 -I benchmarks/scale.py 0.5B build/small.json --fetch
python3 -I benchmarks/scale.py 1.5B build/medium.json --max-mib 1100 --fetch
python3 -I benchmarks/scale.py 7B build/large.json --max-mib 4600 --fetch
python3 -I tests/scale_report.py
```

Omit --fetch for offline use. Allow space for both shards, the merged GGUF,
an encrypted copy and one anonymous plaintext file. No keys or weights are
committed. The CLI and server retain the 1 GiB default cap. The optional
--scratch-reserve-mib check reads available blocks on the pinned directory
and rounds up the file and headroom separately. It is incompatible with
memfd. Free space can change after the check. Write failures must still
abort loading. Payload limits do not cap total engine RSS.

For each size the experiment checks rejection one MiB below the minimum
integer cap and compares raw and protected loads in ABBA order. All
generations must start with empty KV state and return identical answer
digests within that size. Each process does one warm-up and two measured
generations. The local results describe this machine and filesystem cache.
Two samples per loading mode cannot establish a latency distribution.

| Model | Median protected load (ms) | Median peak RSS (MiB) |
| --- | ---: | ---: |
| 0.5B | 1185.02 | 545.13 |
| 1.5B | 2644.63 | 1161.45 |
| 7B | 11122.71 | 4554.01 |

The merged 7B pin is the locally recorded output of the pinned merger
after validating both upstream parts. CI checks the stored observations
offline. Only the small model is downloaded for routine real-model CI.
