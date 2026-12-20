# 三仓联合发布门禁 · Joint release gate

[Workflow](../.github/workflows/ci.yml) · [Pinned inputs](../contracts/joint.json) · [Verifier](../tools/joint_gate.py) · [Refusal tests](../tests/joint_gate.py)

Both native **verify** jobs feed the [supply-chain gate](supply-chain.md). The workflow does not publish a release or push an image. Ordinary pull requests run contract tests without downloading model weights. Use a manual run on a reviewed commit or a push containing `[container]` on main or a `codex/release-*` branch. Branch tests are rehearsals. Rerun all jobs together after a failure.

## 运行与信任边界

入口位于 ModelShield。本仓库负责交付目录，另外两个仓库分别提供经锁定的审计工具和网关源码。无需写入其他仓库或配置跨仓令牌。[双架构验收](../.github/workflows/native.yml)只申请读取内容权限。仅独立来源证明任务可申请 OIDC 令牌和写入证明。维护者需核对可信提交、工作流、运行编号和[最终发布策略](supply-chain.md)。分支演练成功不等于主分支正式授权。

- **container** 只编译一次。取同一个构建容器的 /dist 与 /rootfs，使用独立的 scratch 打包上下文。原始镜像通过真实模型冒烟测试后，归档 dist，传递 Actions 制品 ID、原始 tar.gz 的 SHA-256 和运行尝试号。交付清单保留 pending，不回写结果。
- **audit** 在新运行器按 ID 下载，核对摘要后仅恢复受限路径、类型、大小和数量的普通文件。候选冻结为只读。核验镜像单层库存、配置、服务 ELF 与交付文件的一致性。按锁下载 [BinaryGuard v0.5.0](https://github.com/Zykis1024/BinaryGuard/releases/tag/v0.5.0)，检查发行包、build.json、工具摘要与策略，再执行正式 v1 audit。通用 scan 结果无效。
- **live** 重新下载同一制品和静态证据，复算报告和已锁定的收据摘要后才允许加载镜像。只构建网关，锁定[带有本地路由的提交](https://github.com/Zykis1024/SecureLLM-Infra-Lab/commit/b7526f62aeeebefeba4d127fcf27ba587b904831)。它来自网关草稿 PR 38，不包含独立的 Redis 分支。运行前后复核两端镜像 ID、标签、架构及源代码。镜像重导入后 ID 改变会停止。禁止修改历史记录来强行对齐。
- 使用同一候选中的发布 CLI、服务和锁定的 Qwen 权重，测试临时密封包与坏签名副本。两对预热后交替比较 30 对直连与网关输出。检查鉴权、策略、忙碌、断连、恢复、请求关联及计数。随后执行[运行时漂移演练](isolation.md)，独立核对隔离前后的生成次数与网关审计。随后按同一镜像 ID 运行[三副本故障恢复与滚动升级](rolling-upgrades.md)。每次都重新生成观测，再执行一次带联合证据的 BinaryGuard 审计。两份报告有不同随机运行号，各自检查时间窗口、退出码与完整规则覆盖。
- **verify** 等待当前架构的上述任务成功，在独立运行器恢复原始归档和证据。使用上游独立传递的公钥指纹验证 Ed25519 签名，重新计算原始归档、目录、策略、两份报告、收据、联调统计与运行身份，执行拒绝测试。结果和摘要在任务摘要中查看。任何缺项、错配、报告重放或非零退出都阻断通过。只重跑部分任务会因尝试号不匹配而被拒绝。

审计工具固定为发行版的 v1 接口。joint.json 的 binaryguard_bundled_policy_sha256 验证工具发行包 build.json 记录的出厂策略。实际审计显式传入本仓库的 policy.json，由分架构工具锁核对摘要并复查收据。只有推理服务可以新增依赖 libssl.so.3。升级时一起复核版本、发行提交、两个架构的下载摘要与[工具锁](../contracts/binaryguard/v1/README.md)。网关升级需核对 joint.json、native.yml 检出提交和 supply.json 的依赖锁。模型与 llama.cpp 由[输入锁](../inference/lock.json)约束。固定版本不代表最新版本。

## 独立复核

Actions 保留 7 天的候选和脱敏证据。下载当前运行的 modelshield-linux-amd64 和 modelshield-live-amd64 两份制品，分别解压至独立目录。保留 tar.gz 原字节。以下命令使用对应提交的干净检出、Python 3.12、jsonschema 和 OpenSSL 3 或以上版本。离线复验可在另一种 CPU 上执行，不运行候选二进制。准备全新的恢复目录。

从已核验的 GitHub 运行摘要独立取得 REVISION、RUN_ID、ATTEMPT、ARCHIVE_SHA、KEY_SHA、STATIC_SHA、OBSERVATIONS_SHA 和 GATEWAY_IMAGE。后三项对应 decision.json 的 static_receipt_sha256、observations_sha256 和 gateway_image。不要仅信任随包附带的值。ARCHIVE 和 EVIDENCE 指向下载的 tar.gz 与含 decision.json 的目录。

```bash
set -euo pipefail
common=(--archive "$ARCHIVE" --sha256 "$ARCHIVE_SHA" --revision "$REVISION" --arch amd64 --dist build/frozen)
mkdir -p build
python3 -I tools/joint_gate.py restore "${common[@]}"
python3 -I tools/joint_gate.py verify "${common[@]}" --evidence "$EVIDENCE" \
  --static-sha "$STATIC_SHA" --observations-sha "$OBSERVATIONS_SHA" \
  --gateway-image "$GATEWAY_IMAGE" --run "$RUN_ID:$ATTEMPT" --key-sha "$KEY_SHA"
```

每次运行使用一次性私钥，在临时目录内生成并销毁。公钥指纹由不同于证据包的作业输出传递。离线签名验证依赖可信的带外指纹和工作流来源，不能证明运行器未受损，也不代表组织的长期发布者身份。证据包不含私钥、模型、密封包、请求原文或网关凭据。静态报告和运行观测只用于本次验收，不得复用为其他候选的新授权。

同一镜像还需通过[多网关一致性验收](consensus.md)。缺失成员、旧令牌发布、提前排空或失去多数派后仍生成都会阻断交付。
