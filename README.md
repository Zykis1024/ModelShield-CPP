![ModelShield-CPP · Encrypted model delivery for llama.cpp](docs/media/modelshield.svg)

**English** · [简体中文](README.zh-CN.md) · [Try it](#five-minute-demo) · [SDK and HTTP](docs/guide.md) · [Security model](docs/guide.md#trust-boundaries) · [Experiments](#what-does-verification-cost) · [All docs](docs/README.md)

**ModelShield-CPP** packages a single GGUF file for local inference. A C++20 loader checks the publisher, the requested release and the encrypted weights before handing a verified file handle to llama.cpp. A local HTTP server can reuse that model across requests.

**Can an authentic model still be too old?** [Managed loading](docs/publisher-trust.md) remembers the highest accepted sequence even across signing-key rotation. Two signed packages can both say `demo/v1`. After accepting sequence 7, the loader rejects sequence 2. [Try the rotation and one-use recovery demo](examples/trust_demo.py) without model weights.

[Development build 0.0.9](CMakeLists.txt) · [Linux CI](https://github.com/Zykis1024/ModelShield-CPP/actions/workflows/ci.yml) · [Changelog](CHANGELOG.md) · [Release notes](docs/release/README.md) · [Apache-2.0](LICENSE) · [Security reporting](SECURITY.md)

[Three-repository release gate](docs/joint-release.md) checks the same Linux archive with BinaryGuard and 30 paired gateway requests. Both AMD64 and ARM64 run the same checks on native hosts.

[Verify a candidate offline](docs/supply-chain.md) using GitHub provenance, two CycloneDX inventories and the signed dependency decision. The [OpenVEX review and SBOM diff](docs/remediation.md) track outstanding advisories across the Debian 12 to 13 upgrade.

The [runtime dependency graph](docs/reachability.md) explains why each library ships. Native smoke tests compare ELF dependencies with loader observations during inference and rejected loads.

Two clean native builds compare both ELF programs, every runtime file and a fixed inference response. [Rebuilds and Debian update checks](docs/reproducibility.md) explain how a changed package holds a release.

[Runtime isolation](docs/isolation.md) checks cgroup v2 limits before startup and seals file access after loading. A live verifier rechecks the kernel policy and quarantines a drifting replica. The joint gate tests direct and gateway requests before and after a CPU quota change.

[Roll a signed release across three replicas](docs/rolling-upgrades.md). The gateway admits only the approved manifest, drains existing requests and refuses a downgrade even after restarting.

[Coordinate two gateways](docs/consensus.md) with a three-member etcd cluster. Exercise stale leaders, split connectivity, overlapping requests and quorum loss.

[Recover the identity controller](docs/issuer-recovery.md) after a lost commit acknowledgement or a partial gateway switch.

[Renew workload identities](docs/workload-identity.md) during inference. Exercise isolated grant signers, a partial rollout and revocation on an existing TLS connection.

[Authorize each generation](docs/inference-channel.md) with mutual TLS 1.3 and a one-use grant in consensus mode. Race two identical submissions and check the generation count.

[Rotate control-plane identities](docs/control-identity.md) on live connections. Check mutual TLS, per-role etcd access and recovery from an incomplete certificate deployment.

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

## From package to inference

![Publishing encrypts and signs weights. Startup validates them once. Requests use the loaded model. BinaryGuard audits the CLI and server separately.](docs/media/architecture.svg)

| Stage | What to inspect |
| --- | --- |
| Publish | [Sealed v1](docs/sealed-format-v1.md) uses libsodium secretstream for the weights. An Ed25519 signature covers the manifest, including the SHA-256 of the ciphertext. |
| Authorize | [Sealed v2](docs/publisher-trust.md) adds a publisher, key fingerprint and release sequence. The store checks revocation and replay before engine admission. |
| Load | [LoadPolicy](include/modelshield/load_policy.hpp) supplies external trust inputs. [SecureModel](inference/secure_model.cpp) closes the temporary handle before readiness. Failed verification stops before the engine call. |
| Serve | [HTTP v1](contracts/http/v1/README.md) offers non-streaming chat on loopback. Each request gets a fresh context. A second concurrent inference gets HTTP 503. |
| Audit | [BinaryGuard](https://github.com/Zykis1024/BinaryGuard) checks the final Linux executables against [a versioned policy](contracts/binaryguard/v1/policy.json). Its audit runs separately from inference. |

**Trust boundary.** The model ID, version and size are visible. The loader writes plaintext to an unlinked temporary file that may reach disk. A compromised host can read model memory. The standalone HTTP baseline has no built-in user authentication or TLS. Keep it on a trusted host. [Deployment limits](docs/guide.md#trust-boundaries)

## What does verification cost?

![Median startup in milliseconds for raw GGUF, sealed SDK and sealed HTTP was 227.92, 1840.33 and 1846.33. Warm engine generation took 136.45, 136.40 and 137.89 ms.](docs/media/timings.svg)

On an Apple M5 with Qwen2.5-0.5B-Instruct Q4_K_M, the sealed SDK added **1.612 s** at startup across six paired trials (median difference). Warm engine generation medians differed by **0.05 ms**. Reusing the loaded model spreads the startup cost across requests.

The chart uses separate zero-based scales. These are archived **0.0.8** CPU measurements. The HTTP process also completed 1,200 sequential requests with a full-response P95 of **157.75 ms**. This short run does not establish long-term stability or concurrent throughput.

Replay the [raw measurements](experiments/phase-7/observations.jsonl) offline with Python 3.9+.

```sh
python3 -I benchmarks/acceptance.py --replay experiments/phase-7/observations.jsonl
```

[Experiment design](docs/phase-7-report.md) · [Full dashboard](experiments/phase-7/dashboard.svg) · [Summary JSON](experiments/phase-7/summary.json) · [Chart source](tools/readme_chart.py)

## Integration evidence

- **[SecureLLM-Infra-Lab](https://github.com/Zykis1024/SecureLLM-Infra-Lab)** handles the optional gateway route. [60 paired requests](docs/phase-9-report.md) through a pinned adapter and directly to the ARM64 service matched on answer digest and stop reason.
- **[BinaryGuard 0.5.0](contracts/binaryguard/v1/README.md)** audited the original ARM64 and AMD64 Linux candidates. [Joint acceptance](https://github.com/Zykis1024/BinaryGuard/blob/main/docs/phase-5-report.md) includes live gateway replay on ARM64. Historical receipts cover only those artifacts. New builds require fresh checks.

[Contributing](CONTRIBUTING.md) · [Code of conduct](CODE_OF_CONDUCT.md) · [Third-party software](THIRD_PARTY.md) · [Privacy review](docs/release/privacy.md) · [Roadmap](ROADMAP.md)
