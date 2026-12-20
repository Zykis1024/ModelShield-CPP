![ModelShield-CPP · 面向 llama.cpp 的模型加密交付](docs/media/modelshield.svg)

[English](README.md) · **简体中文** · [五分钟演示](#五分钟演示) · [命令参考](docs/commands.zh-CN.md) · [加载 SDK](docs/phase-5-report.md) · [实验结果](#保护模型需要多少时间) · [文档索引](docs/README.md)

**ModelShield-CPP** 用于打包和加载单文件 GGUF 模型。C++20 SDK 在 llama.cpp 读取权重之前，先验证发布者、目标版本和加密内容。常驻 HTTP 服务可以让多次请求复用同一份模型。

**签名正确、版本名相同的旧模型，还能被拒绝吗？** [v2 发布者信任与防回滚](docs/publisher-trust.md)在模型包之外记录最高发布序号。两个包都叫 `demo/v1` 时，接受序号 7 后再加载序号 2 会被拒绝。轮换签名密钥也不会重置记录。[演示脚本](examples/trust_demo.py)无需下载模型即可复现密钥轮换、拒绝重放和一次性授权回退。

[开发版 0.0.9](CMakeLists.txt) · [Linux CI](https://github.com/Zykis1024/ModelShield-CPP/actions/workflows/ci.yml) · [版本记录](CHANGELOG.md) · [交付说明](docs/release/README.md) · [Apache-2.0](LICENSE) · [安全反馈](SECURITY.md)

[三仓联合发布门禁](docs/joint-release.md)对同一归档执行 BinaryGuard 审计与 30 对真实网关请求，AMD64 与 ARM64 分别在原生运行器上复核签名和证据。

[离线验证候选包](docs/supply-chain.md)可核对 GitHub 构建来源、双架构 CycloneDX 清单和依赖风险决策。[OpenVEX 复核与 SBOM 差异](docs/remediation.md)逐条跟踪 Debian 12 升级到 13 后仍需处理的公告。

[运行时依赖图](docs/reachability.md)给出每个随包库的引入路径，并用真实推理与拒绝加载时的进程快照核对。

[双构建与运行库更新复验](docs/reproducibility.md)在独立原生运行器上核对两个 ELF、运行时文件及固定输入的推理结果。发现软件包变化时，发布门禁等待复核。

[运行时隔离](docs/isolation.md)在启动前核对 cgroup v2 限额，加载后收紧所有线程的系统调用权限。运行时持续核验内核状态，策略漂移后隔离实例。双架构门禁实测配额变更、直连与网关拒绝和监控中断。

[三副本滚动升级](docs/rolling-upgrades.md)使用只读信任快照和原子版本切换。实测崩溃恢复、错误签名、在途请求排空和网关重启防回滚。

[双网关一致性演练](docs/consensus.md)使用三个 etcd 成员，实测旧控制节点隔离、全局排空、网络分区和失去多数派后的拒绝与恢复。

[身份控制器故障接管](docs/issuer-recovery.md)验证双进程选主、加密检查点恢复、部分切换重放和防回滚。

[工作负载身份轮换](docs/workload-identity.md)自动签发短期证书，验证在途推理、双代切换、旧连接撤销和单侧签发故障。

[推理数据面](docs/inference-channel.md)在双网关模式下要求 TLS 1.3 双向认证和逐请求授权，实测并发重放只执行一次。

[控制面身份与证书轮换](docs/control-identity.md)实测 TLS 双向认证、最小权限、长连接撤销、服务端换根和更新中断恢复。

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

## 从发布到推理

![发布时加密并签名，启动时验证并加载一次，在线请求复用权重，BinaryGuard 独立审计发布程序。](docs/media/architecture.svg)

| 环节 | 关键设计 |
| --- | --- |
| 发布 | [加密包 v1](docs/sealed-format-v1.md) 使用 libsodium secretstream 分块加密，Ed25519 签名覆盖包含密文 SHA-256 的清单。 |
| 加载 | [LoadPolicy](include/modelshield/load_policy.hpp) 提供包外信任配置。[SecureModel](inference/secure_model.cpp) 在就绪前关闭临时句柄。校验失败时不会调用推理引擎。 |
| 请求 | [HTTP v1](contracts/http/v1/README.md) 默认监听本地回环地址，提供非流式对话。每次请求创建独立上下文，唯一推理槽被占用时返回 HTTP 503。 |
| 审计 | [BinaryGuard](https://github.com/Zykis1024/BinaryGuard) 在发布时按[版本化策略](contracts/binaryguard/v1/policy.json)检查最终 Linux 可执行文件。 |

**安全边界**　包内的模型名称、版本和长度可见。临时明文文件在写入前解除目录链接，内容仍可能落盘。控制主机的人仍有机会读取内存中的模型。默认单机 HTTP 模式未内置用户认证与 TLS，请限制在可信主机上使用。[加载边界与限制](docs/phase-5-report.md)

## 保护模型需要多少时间？

![原始 GGUF、加密 SDK 和 HTTP 路径的启动中位数依次为 227.92、1840.33、1846.33 毫秒。预热后引擎生成中位数依次为 136.45、136.40、137.89 毫秒。](docs/media/timings.svg)

在 Apple M5 上使用 Qwen2.5-0.5B-Instruct Q4_K_M，六组配对实验中，加密 SDK 相比原始 GGUF 的额外启动耗时中位数为 **1.612 秒**。预热后，两条路径的引擎生成时间中位数相差 **0.05 毫秒**。常驻服务可以让多次请求分摊启动成本。

图中两列分别从零起算，刻度不同。数据来自 **0.0.8** 版本的 CPU 实验。另一次连续请求测试中，HTTP 服务完成了 1,200 次请求，完整响应时间 P95 为 **157.75 毫秒**。这段短测无法证明长期稳定性或并发吞吐能力。

用 Python 3.9+ 离线复算[原始记录](experiments/phase-7/observations.jsonl)。

```sh
python3 -I benchmarks/acceptance.py --replay experiments/phase-7/observations.jsonl
```

[实验方法](docs/phase-7-report.md) · [完整图表](experiments/phase-7/dashboard.svg) · [汇总数据](experiments/phase-7/summary.json) · [绘图源码](tools/readme_chart.py)

## 三仓联动证据

- **[SecureLLM-Infra-Lab](https://github.com/Zykis1024/SecureLLM-Infra-Lab)** 提供可选网关路径。[60 组配对请求](docs/phase-9-report.md)分别经过固定版本的网关适配器和 ARM64 直连服务，回答摘要和停止原因逐组一致。
- **[BinaryGuard 0.5.0](contracts/binaryguard/v1/README.md)** 已静态审计原始 ARM64 和 AMD64 两套 Linux 候选包。[三仓联合验收](https://github.com/Zykis1024/BinaryGuard/blob/main/docs/phase-5-report.md)在 ARM64 上另做了真实网关复测。历史收据只适用于对应的制品，新构建需重新审计。

[贡献指南](CONTRIBUTING.md) · [行为准则](CODE_OF_CONDUCT.md) · [第三方组件](THIRD_PARTY.md) · [公开前审查](docs/release/privacy.md) · [开发路线](ROADMAP.md)
