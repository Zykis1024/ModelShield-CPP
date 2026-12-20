# 可信候选包与离线复核 · Verify a candidate offline

[Workflow](../.github/workflows/ci.yml) · [Native verification](../.github/workflows/native.yml) · [Policy inputs](../contracts/supply.json) · [Verifier](../tools/verify_supply.py) · [Tests](../tests/supply_chain.py)

**A successful rehearsal can record a blocked candidate.** Verification checks who produced the bytes and replays the evidence. Release mode also requires a main-branch build, fresh data and a passing policy on both architectures. No job publishes a release, tag or registry image.

## 离线复核 · Offline verification

Use a reviewed checkout of the exact commit and independently obtain its full SHA, branch, run ID and attempt from the trusted Actions run. Use Python 3.12 with jsonschema 4, OpenSSL 3 and a current GitHub CLI supporting the flags in the verifier. Provision [trusted roots](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/verify-attestations-offline) separately on a trusted online machine. Never run scripts or import roots supplied by a candidate.

从已核对的 Actions 页面获取以下变量。REVISION 为完整提交，RUN_ID 为运行编号，ATTEMPT 为尝试号。REF 取完整分支引用，演练用 `refs/heads/codex/release-workload`，正式检查用 `refs/heads/main`。在线准备时使用新的空目录，单独保存信任根。可将校验工具、独立获取的信任根和完整候选目录带到离线主机。

```bash
gh attestation trusted-root > roots.jsonl
gh run download "$RUN_ID" --repo Zykis1024/ModelShield-CPP \
  --name "trusted-candidates-$REVISION-$ATTEMPT" --dir delivery
```

Run from the reviewed source checkout. Do not unpack the two Linux tarballs. The verifier needs neither Docker nor model weights and never executes the downloaded programs.

```bash
python3 -I tools/verify_supply.py delivery --root roots.jsonl \
  --revision "$REVISION" --ref "$REF" --run "$RUN_ID:$ATTEMPT"
```

| Mode | Exit 0 | Exit 1 | Exit 2 |
| --- | --- | --- | --- |
| Default | Provenance and historical decision verified, including a possible hold | — | Invalid, incomplete or unverifiable evidence |
| Append `--require-clean` | Fresh dependency clearance on either branch | Held by dependency policy | Invalid evidence, stale data or failed check |
| Append `--require-release` | Fresh, eligible main candidate | Held by policy or branch | Invalid evidence, stale data or failed check |

**正式发布前必须追加 `--require-release`，只接受退出码 0。** 默认命令可复核历史记录。超过五天的数据库和过期例外无法授权当前发布。命令失败时保留原始文件，核对工具版本、提交和运行信息。更换策略或修复依赖后，重新运行完整工作流。

## 如何读证据

1. 普通 PR 只做常规测试。手动运行或推送含 `[container]` 的提交触发[三仓验收](joint-release.md)。AMD64 和 ARM64 各自原生构建一次，分别进行两次 BinaryGuard 审计、30 对真实推理比对和一次性签名复验。归档经制品 ID 传递。两份证据的提交、运行编号及尝试号必须相同。
2. `assemble` 等待两端和常规测试成功，复算每份原始归档。各架构目录包含 tar.gz、原始 evidence、`bom.cdx.json`、`risk.json`、[OpenVEX 与修复记录](remediation.md)。顶层 `release-index.json` 使用 v12 索引绑定[控制器恢复](issuer-recovery.md)、[工作负载轮换](workload-identity.md)、[推理通道](inference-channel.md)、[控制面身份与权限](control-identity.md)、[多网关演练](consensus.md)、[运行时隔离记录](isolation.md)、[双构建与运行库更新记录](reproducibility.md)、[依赖图和加载证据](reachability.md)、历史基线、复核表、所有文件的 SHA-256、两端镜像 ID、策略文件摘要及决策。缺失、增添、替换文件或混用数据库会失败。
3. 仅上游仓库的 main 和指定演练分支进入 `provenance`。该作业仅增加 OIDC 与证明写入权限，按 ID 取回候选，核对三个摘要，不检出项目或运行包内代码。由 [actions/attest](https://github.com/actions/attest) 签发 SLSA v1 来源证明，三个主题为索引和两份原始归档。证明文件为 `provenance.json`。最终组合包保留 14 天。
4. `offline` 用 [gh attestation verify](https://cli.github.com/manual/gh_attestation_verify) 校验工作流路径、仓库、源分支、提交、托管运行器及签名。再核对运行尝试、三个主题、文件集合、两端临时签名与审计证据，重新生成清单并重算策略。CI 还修改来源、运行号、签名、归档、索引、清单和风险记录来确认拒绝行为。
5. 合入主分支后，手动运行时勾选 `require_release` 才请求发布放行。演练只验证证明流程，可为被阻断的候选保留可追溯证据。仓库未自动发布任何内容。

## 盘点与风险策略

- [CycloneDX 1.6 清单](../tools/inventory.py)记录交付文件摘要、基础镜像、编译器、构建参数、llama.cpp 和两个内嵌库、Debian 运行库与对应源包。构建时用 dpkg-query 确认源包名称和版本。许可证摘要供审查时定位原文，分发仍需核对随包声明。
- 网关只参与联调。标为 `gateway-only` 的 Python 分发包来自锁定依赖和许可表，每次联调都与实际镜像中安装的名称及版本比较。模型权重只记录摘要。清单不覆盖网关完整基础系统、构建主机或所有静态内嵌代码。
- [扫描脚本](../tools/supply_ci.sh)按 SHA-256 校验 Grype 与格式规范，同一次更新的数据库扫描两个架构。保留工具版本、库来源与校验值、构建和扫描时间、包标识、公告、严重性、修复状态和已知利用标志。离线复核重算已签名数据上的规则，不重新查询公告库。
- [VEX 复核](remediation.md)独立跟踪旧阻断项。缺少修复依据、过期、运行库或基础镜像偏离复核范围均阻断放行。
- [策略](../tools/supply.py)阻断 Critical、Unknown、已知被利用项以及未获例外的 High。无修复版本仍按风险处理。例外仅可为精确的公告 ID 与版本化 PURL 配对，需记录 `reason`、`reviewer`、带时区的 `issued` 和 `expires`，期限至多 30 天。例外需随策略提交评审，当前列表为空。
- 同一源包公告可同时出现在两端。源包命中需逐条核实实际交付代码是否受影响，零命中也无法证明所有代码安全。来源证明依赖已审查的流程、可信构建环境和独立信任根，无法排除已被控制的构建器或错误的扫描结果。
