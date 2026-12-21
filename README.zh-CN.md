![ModelShield-CPP · 面向 llama.cpp 的模型加密交付](docs/media/modelshield.svg)

<div align="center">

**中文**　[English](README.md)　 · 　**[五分钟演示](#五分钟演示)**　 · 　[加载 SDK](docs/phase-5-report.md)　 · 　[性能实验](#保护模型需要多少时间)　 · 　[文档](docs/README.md)　 [![CI](https://github.com/Zykis1024/ModelShield-CPP/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Zykis1024/ModelShield-CPP/actions/workflows/ci.yml)

</div>

**ModelShield-CPP** 用于打包和加载单文件 GGUF 模型。C++20 SDK 在 llama.cpp 读取权重之前，先验证发布者、目标版本和加密内容。常驻 HTTP 服务可以让多次请求复用同一份模型。

## 签名有效，为什么仍被拒绝？

[密钥轮换演示](examples/trust_demo.py)给两个包都标上 `demo/v1`。受管加载器单独记录已接受的最高发布序号，轮换密钥后仍沿用这份记录。

| 加载请求 | 结果 | 最高序号 |
| --- | --- | --- |
| 信任新密钥后加载序号 2 | **通过** | 2 |
| 重新加载已签名的序号 1 | **拒绝** · `rollback_denied` | 2 |
| 带一次性恢复许可加载序号 1 | **通过一次** | 2 |
| 重用同一张许可 | **拒绝** · `recovery_mismatch` | 2 |

[发布者信任与恢复](docs/publisher-trust.md)　 · 　[命令参考](docs/commands.zh-CN.md)　 · 　[安全边界](docs/guide.md#trust-boundaries)

> **发布状态**　[双架构验收记录](https://github.com/Zykis1024/ModelShield-CPP/actions/runs/50728698339)中，两种架构的构建和推理测试均通过。[依赖复审](docs/vendor-review.md)仍有 4 项阻断，签名未执行。[源码快照](docs/qualification.md)仅供开发复验。

## 五分钟演示

在 macOS 或 Linux 本地检出仓库后，用 **131,075 字节合成数据**和临时密钥体验完整的加密打包与验证流程。演示调用真实的 C++ 命令行程序，无需下载模型，也无需 GPU、API 密钥或 Docker。

按操作系统选择一组依赖安装命令。

```sh
# Ubuntu 24.04
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build libssl-dev libsodium-dev openssl python3
```

```sh
# macOS，需已安装 Xcode 命令行工具和 Homebrew
brew install cmake ninja openssl libsodium python
```

在仓库根目录执行

```sh
sh examples/quickstart.sh
```

脚本在 `build/quickstart` 下构建 CLI，打包后删除签名私钥，再逐字节比对还原结果。下面四行 **REJECT 都是预期结果**。只要错误码不符或错误路径留下导出文件，脚本就会失败。

```text
PACK    131075 bytes -> 131150 encrypted bytes
VERIFY  publisher, demo/v1 and all encrypted blocks verified
REJECT  changed signature -> signature_invalid (no output)
REJECT  expected v2 -> release_mismatch (no output)
REJECT  wrong data key -> authentication_failed (no output)
RESTORE output matches input byte for byte
REJECT  damaged last block -> authentication_failed (no output)
```

[演示源码](examples/sealed_demo.py) · [完整测试](docs/commands.zh-CN.md#从源码运行) · [运行真实 GGUF](docs/commands.zh-CN.md#构建推理库并验证原始-gguf)

**接着试一次回滚。** 在上一步的仓库根目录运行下方命令。演示使用临时信任库，接受序号 2 后拒绝旧包。一次性恢复可以放行序号 1，最高已接受序号仍为 2。

```sh
python3 -I examples/trust_demo.py --cli build/quickstart/modelshield-cli
```

**读源码**　从[模型包](src/package.cpp)跟到[分块认证](src/sealed_stream.cpp)、[准入与恢复](src/trust.cpp)和[推理入口](inference/secure_model.cpp)。试着指出签名正确的旧模型在哪一步被拒绝。

| 从哪开始 | 可以观察什么 |
| --- | --- |
| [五分钟演示](#五分钟演示) | 不下载权重，用合成文件验证签名、解密和损坏拒绝。 |
| [安装 SDK](docs/installed-sdk.md) · [本地推理](docs/guide.md#run-a-local-model) | 从可信文件句柄交给 llama.cpp，再用不同的请求上下文复用模型。 |
| [性能对照](#保护模型需要多少时间) | 同一份模型上比较串行与预读、独立权重与共享权重。 |
| [联合验收](#三仓联动证据) | 分别检查 Linux 构建、网关请求和发布资格。 |

## 从发布到推理

![发布时加密并签名，启动时验证并加载一次，在线请求复用权重，BinaryGuard 独立审计发布程序。](docs/media/architecture.svg)

| 环节 | 关键设计 |
| --- | --- |
| 发布 | [加密包 v1](docs/sealed-format-v1.md) 使用 libsodium secretstream 分块加密，Ed25519 签名覆盖包含密文 SHA-256 的清单。 |
| 加载 | [LoadPolicy](include/modelshield/load_policy.hpp) 提供包外信任配置。[SecureModel](inference/secure_model.cpp) 在就绪前关闭临时句柄。校验失败时不会调用推理引擎。 |
| 请求 | [HTTP v1](contracts/http/v1/README.md) 默认监听本地回环地址，提供非流式对话。每次请求创建独立上下文，默认单槽、无等待队列时，忙碌中的服务对并发请求返回 HTTP 503。 |
| 审计 | [BinaryGuard](https://github.com/Zykis1024/BinaryGuard) 在发布时按[版本化策略](contracts/binaryguard/v1/policy.json)检查最终 Linux 可执行文件。 |

**安全边界**　包内的模型名称、版本和长度可见。临时明文文件在写入前解除目录链接，内容仍可能落盘。控制主机的人仍有机会读取内存中的模型。默认单机 HTTP 模式未内置用户认证与 TLS，请限制在可信主机上使用。[加载边界与限制](docs/phase-5-report.md)

## 保护模型需要多少时间？

### 加载与内存

同一台 macOS ARM64 主机使用 Qwen2.5 0.5B 的两组独立实验。下面每行只比较同一组内的配置。

| 实验 | 基线 | 可选配置 | 观察结果 |
| --- | ---: | ---: | --- |
| [加载中位数](experiments/scale/pipeline.json) | 串行 1,137 ms | 预读 971 ms | 12 次交替加载，耗时减少 14.6% |
| [双上下文常驻内存](experiments/queue/scheduling.json) | 独立权重 1,048 MiB | 共享权重 551 MiB | 排空后最高采样 RSS 减少 47.5% |
| 双上下文吞吐量 | 6.142 请求/秒 | 6.147 请求/秒 | 每种配置 384 次计时请求，差异很小 |

[`--pipeline-reads`](docs/pipeline.md) 适用于加密模型的 CLI 推理。[双上下文服务](docs/parallel.md)需显式固定载荷摘要。加上 `--weights shared` 可共享一份 CPU 模型，各请求仍独立分配上下文与采样器。默认保持单槽。采样未覆盖瞬时内存峰值，结果不能外推至 GPU 或更大模型。

[模型规模对照](docs/scale.md) · [一小时队列实验](docs/queue-soak.md) · [上下文开销](docs/context-profile.md)

### 早期版本的启动与生成


![原始 GGUF、加密 SDK 和 HTTP 路径的启动中位数依次为 227.92、1840.33、1846.33 毫秒。预热后引擎生成中位数依次为 136.45、136.40、137.89 毫秒。](docs/media/timings.svg)

在 Apple M5 上使用 Qwen2.5-0.5B-Instruct Q4_K_M，六组配对实验中，加密 SDK 相比原始 GGUF 的额外启动耗时中位数为 **1.612 秒**。预热后，两条路径的引擎生成时间中位数相差 **0.05 毫秒**。常驻服务可以让多次请求分摊启动成本。

图中两列分别从零起算，刻度不同。数据来自 **0.0.8** 版本的 CPU 实验。另一次连续请求测试中，HTTP 服务完成了 1,200 次请求，完整响应时间 P95 为 **157.75 毫秒**。这段短测无法证明长期稳定性或并发吞吐能力。

用 Python 3.9+ 离线复算[原始记录](experiments/phase-7/observations.jsonl)。

```sh
python3 -I benchmarks/acceptance.py --replay experiments/phase-7/observations.jsonl
```

[实验方法](docs/phase-7-report.md) · [完整图表](experiments/phase-7/dashboard.svg) · [汇总数据](experiments/phase-7/summary.json) · [绘图源码](tools/readme_chart.py)

## 三仓联动证据

| 检查对象 | 实现与复验 |
| --- | --- |
| 构建产物 | [BinaryGuard](https://github.com/Zykis1024/BinaryGuard) 复核同一份原生候选包。[独立 Clang 实验](docs/build-audit.md)将自有源码的 LLVM 属性与对应 ELF 的检查结果放在一起。 |
| 模型请求 | [SecureLLM-Infra-Lab](https://github.com/Zykis1024/SecureLLM-Infra-Lab) 在 AMD64 和 ARM64 上分别与直连推理进行 [30 对请求比较](docs/joint-release.md)。 |
| 运行中的副本 | [隔离与漂移检测](docs/isolation.md) · [滚动升级](docs/rolling-upgrades.md) · [双网关协调](docs/consensus.md) |
| 身份与授权 | [控制面证书](docs/control-identity.md) · [单次推理授权](docs/inference-channel.md) · [在线轮换](docs/workload-identity.md) · [签发服务恢复](docs/issuer-recovery.md) |
| 发布资格 | [独立重建](docs/reproducibility.md) · [运行库依赖](docs/reachability.md) · [SBOM 与 OpenVEX](docs/remediation.md) · [签名前复核](docs/clearance.md) · [离线验证](docs/supply-chain.md) |

复验[三仓版本清单](contracts/qualification-v2.json)时请使用[固定提交](https://github.com/Zykis1024/ModelShield-CPP/tree/2feac631c42d05ca7a5f79cceebea7f906d81ab4)。后续文档提交不在快照中。

[开发版 0.0.9](CMakeLists.txt) · [版本记录](CHANGELOG.md) · [交付说明](docs/release/README.md) · [Apache-2.0](LICENSE) · [安全反馈](SECURITY.md)

[贡献指南](CONTRIBUTING.md) · [行为准则](CODE_OF_CONDUCT.md) · [第三方组件](THIRD_PARTY.md) · [公开前审查](docs/release/privacy.md) · [开发路线](ROADMAP.md)

---

<div align="center">

[01 安全网关](https://github.com/Zykis1024/SecureLLM-Infra-Lab)　 / 　**02 模型加载**　 / 　[03 制品审计](https://github.com/Zykis1024/BinaryGuard/blob/main/README.zh-CN.md)

</div>
