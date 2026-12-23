<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/wordmark-dark.svg">
    <img width="470" src="docs/media/wordmark.svg" alt="ModelShield-CPP">
  </picture>
</p>

<div align="center">

Verify signed, encrypted GGUF packages before llama.cpp loads the weights. Use the C++20 SDK or serve over local HTTP.

**[Five-minute demo](#five-minute-demo)**　 · 　[Watch demo](https://zykis1024.github.io/SecureLLM-Infra-Lab/#model)　 · 　[Docs](docs/README.md)　 · 　[简体中文](README.zh-CN.md)

</div>

[![Packaging, tamper detection, rollback denial and single-use recovery.](docs/media/replay.gif)](https://zykis1024.github.io/SecureLLM-Infra-Lab/#model)

<div align="center">

[Replay script](examples/trust_demo.py)　 · 　[Walkthrough](docs/tour.md)　 · 　[![CI](https://github.com/Zykis1024/ModelShield-CPP/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Zykis1024/ModelShield-CPP/actions/workflows/ci.yml)

</div>

**Even a signed release can be stale.** [Managed loading](docs/publisher-trust.md) remembers the highest accepted sequence across key rotation. After accepting release 2, a one-use permit can restore release 1 while the high-water mark stays at 2.

> **Release status.** The [two-architecture run](https://github.com/Zykis1024/ModelShield-CPP/actions/runs/50728698339) passed build and inference checks. Four [dependency findings](docs/vendor-review.md) blocked signing. The [source inventory](docs/qualification.md) is an unsigned development checkpoint.

## Five-minute demo

Use a local checkout on macOS or Linux. This runs the real packaging CLI with **131,075 synthetic bytes** and temporary keys. It needs no model download, GPU, API key or Docker. Install only the dependencies for your platform.

<details>
<summary><b>Install dependencies on Ubuntu or macOS</b></summary>

```sh
# Ubuntu 24.04
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build libssl-dev libsodium-dev openssl python3
```

```sh
# macOS with Xcode Command Line Tools and Homebrew
brew install cmake ninja openssl libsodium python
```

</details>

From the repository root, build the CLI and test tamper detection. Then replay key rotation and recovery.

```sh
sh examples/quickstart.sh
python3 -I examples/trust_demo.py --cli build/quickstart/modelshield-cli
```

<details>
<summary>Expected output of the first command, including four deliberate rejections</summary>

```text
PACK    131075 bytes -> 131150 encrypted bytes
VERIFY  publisher, demo/v1 and all encrypted blocks verified
REJECT  changed signature -> signature_invalid (no output)
REJECT  expected v2 -> release_mismatch (no output)
REJECT  wrong data key -> authentication_failed (no output)
RESTORE output matches input byte for byte
REJECT  damaged last block -> authentication_failed (no output)
```

</details>

[Packaging script](examples/sealed_demo.py) · [SDK integration](docs/installed-sdk.md) · [Real inference](docs/guide.md#run-a-local-model) · [Trust boundaries](docs/guide.md#trust-boundaries)

## What does verification cost?

![Median startup in milliseconds for raw GGUF, sealed SDK and sealed HTTP was 227.92, 1840.33 and 1846.33. Warm engine generation took 136.45, 136.40 and 137.89 ms.](docs/media/timings.svg)

On Apple M5 with Qwen2.5-0.5B-Instruct Q4_K_M, the sealed SDK added **1.61 s** at startup. Warm generation medians differed by **0.05 ms**. These archived 0.0.8 charts use separate scales.

[Method](docs/phase-7-report.md) · [Shared weights and pipelining](docs/tour.md#loading-and-memory) · [Integration evidence](docs/tour.md#integration-evidence)

---

[Security](SECURITY.md) · [Contribute](CONTRIBUTING.md) · [Apache-2.0](LICENSE) · [Third-party software](THIRD_PARTY.md)

<div align="center">

[01 Gateway](https://github.com/Zykis1024/SecureLLM-Infra-Lab/blob/main/README.en.md)　 / 　**02 Model runtime**　 / 　[03 Build audit](https://github.com/Zykis1024/BinaryGuard)

</div>
