# Documentation · 文档索引

[工程手册](tour.zh-CN.md) · [Engineering guide](tour.md)

[English home](../README.md) · [中文首页](../README.zh-CN.md) · [English guide](guide.md) · [中文命令参考](commands.zh-CN.md)

## Choose a task · 按任务阅读

| Goal · 目标 | Start here · 入口 | Check the implementation · 核对实现 |
| --- | --- | --- |
| Run without weights · 无模型体验 | [Five-minute demo](../README.md#five-minute-demo) | [CLI demo](../examples/sealed_demo.py) |
| Choose a format · 选择包格式 | [Plain](package-format-v1.md) · [Signed](signed-format-v1.md) · [Sealed](sealed-format-v1.md) | [API](../include/modelshield/sealed.hpp) · [Stream](../src/sealed_stream.cpp) |
| Manage publishers · 密钥轮换与防回滚 | [Sealed v2](publisher-trust.md) · [Demo](../examples/trust_demo.py) | [State](../src/trust.cpp) · [Tests](../tests/trust.py) |
| Protect a release · 加载策略 | [Trust boundaries](guide.md#trust-boundaries) · [SDK 接入](phase-5-report.md) | [Policy](../include/modelshield/load_policy.hpp) · [Loader](../inference/secure_model.cpp) |
| Send a request · 本地推理 | [HTTP v1](../contracts/http/v1/README.md) · [Example](../contracts/http/v1/request.json) | [Server](../server/service.cpp) · [Tests](../tests/http_service.py) |
| Reproduce measurements · 复算性能 | [Method](phase-7-report.md) · [Dashboard](../experiments/phase-7/dashboard.svg) | [Observations](../experiments/phase-7/observations.jsonl) · [Replay](../benchmarks/acceptance.py) |
| Trace runtime libraries · 运行时依赖 | [Graph and measurements](reachability.md) | [Analyzer](../tools/reachability.py) · [Tests](../tests/dependency_graph.py) |
| Reproduce a build · 双构建与安全更新 | [Scope and replay](reproducibility.md) | [Measurement](../tools/reproducible.py) · [Tests](../tests/reproducible.py) |
| Roll out a model · 可信滚动升级 | [Runbook](rolling-upgrades.md) | [Controller and recovery drill](../integration/modelshield/rollout.py) |
| Coordinate gateways · 双网关一致性 | [Protocol](consensus.md) | [Quorum drill](../integration/modelshield/consensus.py) |
| Recover issuers · 控制器接管 | [Recovery protocol](issuer-recovery.md) | [Crash drill](../integration/modelshield/failover.py) |
| Renew workloads · 身份自动续签 | [Protocol and recovery](workload-identity.md) | [Rotation drill](../integration/modelshield/workload.py) |
| Authorize inference · 推理数据面 | [Protocol](inference-channel.md) | [TLS and grants](../server/channel.hpp) |
| Rotate credentials · 控制面身份与凭据轮换 | [Runbook](control-identity.md) | [Certificate and RBAC drill](../integration/modelshield/identity.py) |
| Isolate inference · 推理进程隔离 | [Policy and timings](isolation.md) | [Linux filters](../server/isolation.hpp) · [Tests](../tests/isolation.py) |
| Track dependency risk · 依赖治理 | [VEX and SBOM changes](remediation.md) | [Review](../contracts/vex/review.json) · [Tests](../tests/remediation.py) |
| Verify provenance · 验证来源 | [Offline verification](supply-chain.md) · [Joint gate](joint-release.md) | [Verifier](../tools/verify_supply.py) · [Tests](../tests/supply_chain.py) |
| Check a build · 交付验证 | [Container](phase-8-report.md) · [BinaryGuard v1](../contracts/binaryguard/v1/README.md) | [Release](../tools/release.py) · [Gate](../tools/release_gate.py) |
| Trace a gateway request · 联调 | [Paired experiment](phase-9-report.md) · [三仓设计](integration-plan.md) | [Gateway adapter](https://github.com/Zykis1024/SecureLLM-Infra-Lab/blob/8202146522ba5badfcbaac6eb1e5da0dbccd9d51/app/modelshield.py) · [Replay](../integration/modelshield/report.py) |

## Reading historical results · 历史记录

The engineering phases below record specific builds. Phase 10 predates the BinaryGuard pin. For the later checks use the [joint report](https://github.com/Zykis1024/BinaryGuard/blob/main/docs/phase-5-report.md) and the [pinned consumer revision](https://github.com/Zykis1024/ModelShield-CPP/tree/2281c01c79aafbdf0d320b50f518b66a8d372f65). The original receipt files are unchanged.

以下编号沿用功能开发时的阶段。Phase 10 的工具尚未锁定，之后的三仓复验已使用 BinaryGuard 0.5.0。复验旧收据要使用上面链接中的固定版本。新构建需重新收集证据。

| Scope · 主题 | Chronological reports · 开发记录 |
| --- | --- |
| Core | [0 工程基础](phase-0-report.md) · [1 文件管理](phase-1-report.md) · [2 来源验证](phase-2-report.md) · [3 分块加密](phase-3-report.md) |
| Inference | [4 原始 GGUF](phase-4-report.md) · [5 加载 SDK](phase-5-report.md) · [6 HTTP](phase-6-report.md) · [7 性能](phase-7-report.md) |
| Delivery | [8 容器](phase-8-report.md) · [9 网关](phase-9-report.md) · [10 交付契约](phase-10-report.md) |

[Roadmap](../ROADMAP.md) · [Study plan](study-plan.md) · [Contribution guide](../CONTRIBUTING.md) · [Security](../SECURITY.md) · [Third-party notices](../THIRD_PARTY.md) · [Privacy review](release/privacy.md) · [Project mark](media/mark.svg)

[Changelog · 版本记录](../CHANGELOG.md) · [Release notes · 交付说明](release/README.md)
