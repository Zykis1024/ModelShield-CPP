# ModelShield-CPP engineering guide

[Project home](../README.md) · [简体中文](tour.zh-CN.md)

## A valid signature on an old model

The [key rotation demo](../examples/trust_demo.py) gives both packages the label `demo/v1`. The managed loader tracks the highest accepted sequence separately and keeps it across signing key changes.

| Load request | Decision | Highest sequence |
| --- | --- | --- |
| Load 2 after trusting the new key | **Accept** | 2 |
| Replay signed release 1 | **Reject** · `rollback_denied` | 2 |
| Recover 1 with a one-use permit | **Accept once** | 2 |
| Reuse that permit | **Reject** · `recovery_mismatch` | 2 |

[Publisher trust and recovery](publisher-trust.md)　 · 　[Security model](guide.md#trust-boundaries)　 · 　[Integration evidence](#integration-evidence)

> **Release status.** The [two-architecture run](https://github.com/Zykis1024/ModelShield-CPP/actions/runs/50728698339) passed build and inference checks. Four [dependency findings](vendor-review.md) blocked signing. The [source inventory](qualification.md) is an unsigned development checkpoint.

## Five-minute demo

Use a local checkout on macOS or Linux. This runs the real packaging CLI with **131,075 synthetic bytes** and temporary keys. It needs no model download, GPU, API key or Docker. Install only the dependencies for your platform.

```sh
# Ubuntu 24.04
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build libssl-dev libsodium-dev openssl python3
```

```sh
# macOS with Xcode Command Line Tools and Homebrew
brew install cmake ninja openssl libsodium python
```

From the repository root, run

```sh
sh examples/quickstart.sh
```

The script builds the CLI under `build/quickstart`, deletes the signing key after packaging and compares the restored file byte for byte. Each rejection below is an **expected test result**. An unexpected result fails the script.

```text
PACK    131075 bytes -> 131150 encrypted bytes
VERIFY  publisher, demo/v1 and all encrypted blocks verified
REJECT  changed signature -> signature_invalid (no output)
REJECT  expected v2 -> release_mismatch (no output)
REJECT  wrong data key -> authentication_failed (no output)
RESTORE output matches input byte for byte
REJECT  damaged last block -> authentication_failed (no output)
```

[Inspect the demo](../examples/sealed_demo.py) · [Run the full test suite](guide.md#build-and-test) · [Try a real GGUF](guide.md#run-a-local-model)

**Try a rollback next.** Run the following from the same checkout. A disposable trust store accepts sequence 2 and refuses the older package. A recovery permit admits sequence 1 once while keeping the highest accepted sequence at 2.

```sh
python3 -I examples/trust_demo.py --cli build/quickstart/modelshield-cli
```

**Read the code.** Follow [packaging](../src/package.cpp), [record authentication](../src/sealed_stream.cpp), [admission and recovery](../src/trust.cpp) and [engine startup](../inference/secure_model.cpp). Find the point where a correctly signed but older release is refused.

| Start here | What to look for |
| --- | --- |
| [Five-minute demo](#five-minute-demo) | Verify a signature, restore synthetic bytes and see a corrupted package rejected. No model download. |
| [Install the SDK](installed-sdk.md) · [Run local inference](guide.md#run-a-local-model) | Hand a verified file handle to llama.cpp and reuse one model across fresh request contexts. |
| [Measurements](#what-does-verification-cost) | Compare serial and pipelined reads, then independent and shared weights. |
| [Integration evidence](#integration-evidence) | Inspect Linux builds, gateway requests and release eligibility separately. |

## From package to inference

![Publishing encrypts and signs weights. Startup validates them once. Requests use the loaded model. BinaryGuard audits the CLI and server separately.](media/architecture.svg)

| Stage | What to inspect |
| --- | --- |
| Publish | [Sealed v1](sealed-format-v1.md) uses libsodium secretstream for the weights. An Ed25519 signature covers the manifest, including the SHA-256 of the ciphertext. |
| Authorize | [Sealed v2](publisher-trust.md) adds a publisher, key fingerprint and release sequence. The store checks revocation and replay before engine admission. |
| Load | [LoadPolicy](../include/modelshield/load_policy.hpp) supplies external trust inputs. [SecureModel](../inference/secure_model.cpp) closes the temporary handle before readiness. Failed verification stops before the engine call. |
| Serve | [HTTP v1](../contracts/http/v1/README.md) offers non-streaming chat on loopback. Each request gets a fresh context. With the default single slot and no waiting queue, a second concurrent inference gets HTTP 503. |
| Audit | [BinaryGuard](https://github.com/Zykis1024/BinaryGuard) checks the final Linux executables against [a versioned policy](../contracts/binaryguard/v1/policy.json). Its audit runs separately from inference. |

**Trust boundary.** The model ID, version and size are visible. The loader writes plaintext to an unlinked temporary file that may reach disk. A compromised host can read model memory. The standalone HTTP baseline has no built-in user authentication or TLS. Keep it on a trusted host. [Deployment limits](guide.md#trust-boundaries)

## What does verification cost?

### Loading and memory

Two independent experiments used Qwen2.5 0.5B on macOS ARM64. Compare configurations within each row.

| Experiment | Baseline | Opt-in mode | Observation |
| --- | ---: | ---: | --- |
| [Median load time](../experiments/scale/pipeline.json) | Serial 1,137 ms | Read-ahead 971 ms | 14.6% less time across 12 interleaved loads |
| [Two-context resident memory](../experiments/queue/scheduling.json) | Independent 1,048 MiB | Shared 551 MiB | 47.5% lower maximum sampled RSS after draining |
| Two-context throughput | 6.142 requests/s | 6.147 requests/s | Similar throughput over 384 timed requests per configuration |

Use [`--pipeline-reads`](pipeline.md) for sealed CLI inference. The [two-slot server](parallel.md) requires an explicit payload digest. Add `--weights shared` to share a CPU model while keeping contexts and samplers private to each request. The default is one slot. Samples can miss transient peaks. Larger models and GPUs need separate measurements.

[Model sizes](scale.md) · [One-hour queue experiment](queue-soak.md) · [Context costs](context-profile.md)

### Earlier startup and generation measurements


![Median startup in milliseconds for raw GGUF, sealed SDK and sealed HTTP was 227.92, 1840.33 and 1846.33. Warm engine generation took 136.45, 136.40 and 137.89 ms.](media/timings.svg)

On an Apple M5 with Qwen2.5-0.5B-Instruct Q4_K_M, the sealed SDK added **1.612 s** at startup across six paired trials (median difference). Warm engine generation medians differed by **0.05 ms**. Reusing the loaded model spreads the startup cost across requests.

The chart uses separate zero-based scales. These are archived **0.0.8** CPU measurements. The HTTP process also completed 1,200 sequential requests with a full-response P95 of **157.75 ms**. This short run does not establish long-term stability or concurrent throughput.

Replay the [raw measurements](../experiments/phase-7/observations.jsonl) offline with Python 3.9+.

```sh
python3 -I benchmarks/acceptance.py --replay experiments/phase-7/observations.jsonl
```

[Experiment design](phase-7-report.md) · [Full dashboard](../experiments/phase-7/dashboard.svg) · [Summary JSON](../experiments/phase-7/summary.json) · [Chart source](../tools/readme_chart.py)

## Integration evidence

| What is checked | Implementation and replay |
| --- | --- |
| Executables | [BinaryGuard](https://github.com/Zykis1024/BinaryGuard) rechecks the same native candidates. A [separate Clang build](build-audit.md) pairs first-party LLVM evidence with the corresponding ELF checks. |
| Requests | [SecureLLM-Infra-Lab](https://github.com/Zykis1024/SecureLLM-Infra-Lab) compares [30 pairs of direct and gateway requests](joint-release.md) on each of AMD64 and ARM64. |
| Running replicas | [Isolation and drift checks](isolation.md) · [Rolling upgrades](rolling-upgrades.md) · [Two-gateway coordination](consensus.md) |
| Identity | [Control-plane certificates](control-identity.md) · [One-use grants](inference-channel.md) · [Live rotation](workload-identity.md) · [Issuer recovery](issuer-recovery.md) |
| Release eligibility | [Independent rebuilds](reproducibility.md) · [Runtime dependencies](reachability.md) · [SBOM and OpenVEX](remediation.md) · [Clearance](clearance.md) · [Offline verification](supply-chain.md) |

Use the [frozen checkout](https://github.com/Zykis1024/ModelShield-CPP/tree/2feac631c42d05ca7a5f79cceebea7f906d81ab4) to replay the [three source inventories](../contracts/qualification-v2.json). Later documentation commits fall outside the snapshot.

[Development build 0.0.9](../CMakeLists.txt) · [Changelog](../CHANGELOG.md) · [Release notes](release/README.md) · [Apache-2.0](../LICENSE) · [Security reporting](../SECURITY.md)

[Contributing](../CONTRIBUTING.md) · [Code of conduct](../CODE_OF_CONDUCT.md) · [Third-party software](../THIRD_PARTY.md) · [Privacy review](release/privacy.md) · [Roadmap](../ROADMAP.md)
