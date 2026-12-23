<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/wordmark-dark.svg">
    <img width="470" src="docs/media/wordmark.svg" alt="ModelShield-CPP">
  </picture>
</p>

<div align="center">

在 llama.cpp 加载权重之前，验证 GGUF 模型包的发布者、签名与版本。用 C++20 SDK 或本地 HTTP 服务运行。

**[五分钟演示](#五分钟演示)**　 · 　[在线演示](https://zykis1024.github.io/SecureLLM-Infra-Lab/?lang=zh#model)　 · 　[文档](docs/README.md)　 · 　[English](README.md)

</div>

[![模型封装、验签、篡改拒绝与一次性恢复](docs/media/replay.gif)](https://zykis1024.github.io/SecureLLM-Infra-Lab/?lang=zh#model)

<div align="center">

[复现脚本](examples/trust_demo.py)　 · 　[逐步解读](docs/tour.zh-CN.md)　 · 　[![CI](https://github.com/Zykis1024/ModelShield-CPP/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Zykis1024/ModelShield-CPP/actions/workflows/ci.yml)

</div>

**签名有效的旧模型也会被拒绝。** [受管加载](docs/publisher-trust.md)记录已接受的最高序号。轮换密钥并接受版本 2 后，版本 1 只能通过一次性许可恢复，最高序号仍为 2。

> **发布状态**　[双架构验收记录](https://github.com/Zykis1024/ModelShield-CPP/actions/runs/50728698339)中，两种架构的构建和推理测试均通过。[依赖复审](docs/vendor-review.md)仍有 4 项阻断，签名未执行。[源码快照](docs/qualification.md)仅供开发复验。

## 五分钟演示

在 macOS 或 Linux 本地检出仓库后，用 **131,075 字节合成数据**和临时密钥体验完整的加密打包与验证流程。演示调用真实的 C++ 命令行程序，无需下载模型，也无需 GPU、API 密钥或 Docker。

<details>
<summary><b>安装依赖 · Ubuntu 或 macOS</b></summary>

```sh
# Ubuntu 24.04
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build libssl-dev libsodium-dev openssl python3
```

```sh
# macOS，需已安装 Xcode 命令行工具和 Homebrew
brew install cmake ninja openssl libsodium python
```

</details>

在仓库根目录运行。第一条命令构建 CLI 并验证打包和篡改处理，第二条复现密钥轮换与恢复。

```sh
sh examples/quickstart.sh
python3 -I examples/trust_demo.py --cli build/quickstart/modelshield-cli
```

<details>
<summary>第一条命令的预期输出，四次拒绝均为测试用例</summary>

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

[打包脚本](examples/sealed_demo.py) · [接入 SDK](docs/installed-sdk.md) · [加载真实模型](docs/guide.md#run-a-local-model) · [安全边界](docs/guide.md#trust-boundaries)

## 保护模型需要多少时间？

![原始 GGUF、加密 SDK 和 HTTP 路径的启动中位数依次为 227.92、1840.33、1846.33 毫秒。预热后引擎生成中位数依次为 136.45、136.40、137.89 毫秒。](docs/media/timings.svg)

在 Apple M5 上使用 Qwen2.5-0.5B-Instruct Q4_K_M，旧版 0.0.8 的密封 SDK 冷启动增加约 **1.61 秒**，预热后引擎生成耗时的中位数相差 **0.05 毫秒**。两张图的横轴尺度不同。

[实验方法](docs/phase-7-report.md) · [共享权重与预读](docs/tour.zh-CN.md#加载与内存) · [三仓联动](docs/tour.zh-CN.md#三仓联动证据)

---

[安全政策](SECURITY.md) · [贡献指南](CONTRIBUTING.md) · [Apache-2.0](LICENSE) · [第三方材料](THIRD_PARTY.md)

<div align="center">

[01 安全网关](https://github.com/Zykis1024/SecureLLM-Infra-Lab)　 / 　**02 模型加载**　 / 　[03 制品审计](https://github.com/Zykis1024/BinaryGuard/blob/main/README.zh-CN.md)

</div>
