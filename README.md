![ModelShield-CPP · Encrypted model delivery for llama.cpp](docs/media/modelshield.svg)

<div align="center">

[简体中文](README.zh-CN.md)　**English**　 · 　**[Try it](#five-minute-demo)**　 · 　[SDK and HTTP](docs/guide.md)　 · 　[Timings](#what-does-verification-cost)　 · 　[Docs](docs/README.md)　 [![CI](https://github.com/Zykis1024/ModelShield-CPP/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Zykis1024/ModelShield-CPP/actions/workflows/ci.yml)

</div>

**ModelShield-CPP** packages a single GGUF file for local inference. A C++20 loader checks the publisher, the requested release and the encrypted weights before handing a verified file handle to llama.cpp. A local HTTP server can reuse that model across requests.

## A valid signature on an old model

The [key rotation demo](examples/trust_demo.py) gives both packages the label `demo/v1`. The managed loader tracks the highest accepted sequence separately and keeps it across signing key changes.

| Load request | Decision | Highest sequence |
| --- | --- | --- |
| Load 2 after trusting the new key | **Accept** | 2 |
| Replay signed release 1 | **Reject** · `rollback_denied` | 2 |
| Recover 1 with a one-use permit | **Accept once** | 2 |
| Reuse that permit | **Reject** · `recovery_mismatch` | 2 |

[Publisher trust and recovery](docs/publisher-trust.md)　 · 　[Security model](docs/guide.md#trust-boundaries)　 · 　[Integration evidence](#integration-evidence)

> **Release status.** The [two-architecture run](https://github.com/Zykis1024/ModelShield-CPP/actions/runs/50728698339) passed build and inference checks. Four [dependency findings](docs/vendor-review.md) blocked signing. The [source inventory](docs/qualification.md) is an unsigned development checkpoint.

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

[Inspect the demo](examples/sealed_demo.py) · [Run the full test suite](docs/guide.md#build-and-test) · [Try a real GGUF](docs/guide.md#run-a-local-model)

**Try a rollback next.** Run the following from the same checkout. A disposable trust store accepts sequence 2 and refuses the older package. A recovery permit admits sequence 1 once while keeping the highest accepted sequence at 2.

```sh
python3 -I examples/trust_demo.py --cli build/quickstart/modelshield-cli
```

**Read the code.** Follow [packaging](src/package.cpp), [record authentication](src/sealed_stream.cpp), [admission and recovery](src/trust.cpp) and [engine startup](inference/secure_model.cpp). Find the point where a correctly signed but older release is refused.

| Start here | What to look for |
| --- | --- |
| [Five-minute demo](#five-minute-demo) | Verify a signature, restore synthetic bytes and see a corrupted package rejected. No model download. |
| [Install the SDK](docs/installed-sdk.md) · [Run local inference](docs/guide.md#run-a-local-model) | Hand a verified file handle to llama.cpp and reuse one model across fresh request contexts. |
| [Measurements](#what-does-verification-cost) | Compare serial and pipelined reads, then independent and shared weights. |
| [Integration evidence](#integration-evidence) | Inspect Linux builds, gateway requests and release eligibility separately. |

## From package to inference

![Publishing encrypts and signs weights. Startup validates them once. Requests use the loaded model. BinaryGuard audits the CLI and server separately.](docs/media/architecture.svg)

| Stage | What to inspect |
| --- | --- |
| Publish | [Sealed v1](docs/sealed-format-v1.md) uses libsodium secretstream for the weights. An Ed25519 signature covers the manifest, including the SHA-256 of the ciphertext. |
| Authorize | [Sealed v2](docs/publisher-trust.md) adds a publisher, key fingerprint and release sequence. The store checks revocation and replay before engine admission. |
| Load | [LoadPolicy](include/modelshield/load_policy.hpp) supplies external trust inputs. [SecureModel](inference/secure_model.cpp) closes the temporary handle before readiness. Failed verification stops before the engine call. |
| Serve | [HTTP v1](contracts/http/v1/README.md) offers non-streaming chat on loopback. Each request gets a fresh context. With the default single slot and no waiting queue, a second concurrent inference gets HTTP 503. |
| Audit | [BinaryGuard](https://github.com/Zykis1024/BinaryGuard) checks the final Linux executables against [a versioned policy](contracts/binaryguard/v1/policy.json). Its audit runs separately from inference. |

**Trust boundary.** The model ID, version and size are visible. The loader writes plaintext to an unlinked temporary file that may reach disk. A compromised host can read model memory. The standalone HTTP baseline has no built-in user authentication or TLS. Keep it on a trusted host. [Deployment limits](docs/guide.md#trust-boundaries)

## What does verification cost?

### Loading and memory

Two independent experiments used Qwen2.5 0.5B on macOS ARM64. Compare configurations within each row.

| Experiment | Baseline | Opt-in mode | Observation |
| --- | ---: | ---: | --- |
| [Median load time](experiments/scale/pipeline.json) | Serial 1,137 ms | Read-ahead 971 ms | 14.6% less time across 12 interleaved loads |
| [Two-context resident memory](experiments/queue/scheduling.json) | Independent 1,048 MiB | Shared 551 MiB | 47.5% lower maximum sampled RSS after draining |
| Two-context throughput | 6.142 requests/s | 6.147 requests/s | Similar throughput over 384 timed requests per configuration |

Use [`--pipeline-reads`](docs/pipeline.md) for sealed CLI inference. The [two-slot server](docs/parallel.md) requires an explicit payload digest. Add `--weights shared` to share a CPU model while keeping contexts and samplers private to each request. The default is one slot. Samples can miss transient peaks. Larger models and GPUs need separate measurements.

[Model sizes](docs/scale.md) · [One-hour queue experiment](docs/queue-soak.md) · [Context costs](docs/context-profile.md)

### Earlier startup and generation measurements


![Median startup in milliseconds for raw GGUF, sealed SDK and sealed HTTP was 227.92, 1840.33 and 1846.33. Warm engine generation took 136.45, 136.40 and 137.89 ms.](docs/media/timings.svg)

On an Apple M5 with Qwen2.5-0.5B-Instruct Q4_K_M, the sealed SDK added **1.612 s** at startup across six paired trials (median difference). Warm engine generation medians differed by **0.05 ms**. Reusing the loaded model spreads the startup cost across requests.

The chart uses separate zero-based scales. These are archived **0.0.8** CPU measurements. The HTTP process also completed 1,200 sequential requests with a full-response P95 of **157.75 ms**. This short run does not establish long-term stability or concurrent throughput.

Replay the [raw measurements](experiments/phase-7/observations.jsonl) offline with Python 3.9+.

```sh
python3 -I benchmarks/acceptance.py --replay experiments/phase-7/observations.jsonl
```

[Experiment design](docs/phase-7-report.md) · [Full dashboard](experiments/phase-7/dashboard.svg) · [Summary JSON](experiments/phase-7/summary.json) · [Chart source](tools/readme_chart.py)

## Integration evidence

| What is checked | Implementation and replay |
| --- | --- |
| Executables | [BinaryGuard](https://github.com/Zykis1024/BinaryGuard) rechecks the same native candidates. A [separate Clang build](docs/build-audit.md) pairs first-party LLVM evidence with the corresponding ELF checks. |
| Requests | [SecureLLM-Infra-Lab](https://github.com/Zykis1024/SecureLLM-Infra-Lab) compares [30 pairs of direct and gateway requests](docs/joint-release.md) on each of AMD64 and ARM64. |
| Running replicas | [Isolation and drift checks](docs/isolation.md) · [Rolling upgrades](docs/rolling-upgrades.md) · [Two-gateway coordination](docs/consensus.md) |
| Identity | [Control-plane certificates](docs/control-identity.md) · [One-use grants](docs/inference-channel.md) · [Live rotation](docs/workload-identity.md) · [Issuer recovery](docs/issuer-recovery.md) |
| Release eligibility | [Independent rebuilds](docs/reproducibility.md) · [Runtime dependencies](docs/reachability.md) · [SBOM and OpenVEX](docs/remediation.md) · [Clearance](docs/clearance.md) · [Offline verification](docs/supply-chain.md) |

Use the [frozen checkout](https://github.com/Zykis1024/ModelShield-CPP/tree/2feac631c42d05ca7a5f79cceebea7f906d81ab4) to replay the [three source inventories](contracts/qualification-v2.json). Later documentation commits fall outside the snapshot.

[Development build 0.0.9](CMakeLists.txt) · [Changelog](CHANGELOG.md) · [Release notes](docs/release/README.md) · [Apache-2.0](LICENSE) · [Security reporting](SECURITY.md)

[Contributing](CONTRIBUTING.md) · [Code of conduct](CODE_OF_CONDUCT.md) · [Third-party software](THIRD_PARTY.md) · [Privacy review](docs/release/privacy.md) · [Roadmap](ROADMAP.md)

---

<div align="center">

[01 Gateway](https://github.com/Zykis1024/SecureLLM-Infra-Lab/blob/main/README.en.md)　 / 　**02 Model runtime**　 / 　[03 Build audit](https://github.com/Zykis1024/BinaryGuard)

</div>
