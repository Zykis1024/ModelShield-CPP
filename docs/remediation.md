# 依赖治理与解禁复核 · Dependency clearance

[Review ledger](../contracts/vex/review.json) · [Generator](../tools/remediation.py) · [Tests](../tests/remediation.py) · [Offline verification](supply-chain.md)

A passing rehearsal proves that the decision can be replayed. To distinguish dependency holds from branch restrictions, verify the candidate with `--require-clean`. Release authorization additionally requires `--require-release` on main. Both modes reject stale evidence. Keep the original checkout for earlier v1 and v2 indices.

## 从上次的 12 条阻断记录开始

[上次验收](https://github.com/Zykis1024/ModelShield-CPP/actions/runs/50568917144)的[签名证明](https://github.com/Zykis1024/ModelShield-CPP/attestations/84065155)覆盖两个归档和一个索引。独立验签后将[索引](../contracts/vex/baseline/release-index.json)、两端清单和风险记录作为只读基线纳入版本管理。验证器固定索引 SHA-256，再从该索引核对每份输入。基线只记录历史风险，当前候选需重新构建、审计、扫描和签名。

本次选用锁定摘要的 Debian 13 trixie-slim 构建器。构建时按真实路径查询 dpkg 归属，离线复核按[七个运行库包](../deploy/runtime.json)重新计算文件与包的映射。新增的 zlib1g 和 libzstd1 也纳入扫描和许可证复核。最终镜像从 scratch 开始，只包含服务、运行库、解释器和许可文件。复核依据为 2026-12-20 获取的 Debian 跟踪记录。[逐项记录](../contracts/vex/review.json)含各公告链接、涉及功能与复核状态。

| Debian 源包 | 随包依赖与复核版本 | 上次阻断项在该版本上的处理依据 |
| --- | --- | --- |
| [glibc](https://security-tracker.debian.org/tracker/source-package/glibc) | libc6 2.41-12+deb13u6 | 5450、5928、19499、84243、5435 有修复依据。146837 涉及消息目录，146838 涉及字符集转换，继续跟踪。 |
| [OpenSSL](https://security-tracker.debian.org/tracker/source-package/openssl) | libssl3t64 3.5.10-1~deb13u1 | 107496、84786、107493 有修复依据。实际镜像带 libcrypto，未打包 libssl。 |
| [GCC 14](https://security-tracker.debian.org/tracker/source-package/gcc-14) | libstdc++6、libgcc-s1 14.2.0-19 | 继续跟踪从 GCC 12 迁移的 95619 和 102010。前者涉及对齐分配，后者涉及可编入程序的模板代码。 |

表中编号统一省略 CVE-2026- 前缀。状态只覆盖候选归档提供的依赖，运行 CLI 的外部主机环境应独立盘点。源包匹配不能单独确认受影响代码已被调用。没有打包某个模块或头文件也不足以证明所有调用路径均不受影响。

## 证据与复核规则

- 每个架构的 `openvex.json` 使用 [OpenVEX 0.2.0](https://github.com/openvex/spec/blob/main/OPENVEX-SPEC.md)，按提交、架构、归档 SHA-256 和组件 PURL 定位产品。范围为上次阻断项与新增阻断项，完整匹配见 `risk.json`。该文档由工作流生成，未声称已获人工批准。
- `remediation.json` 记录旧包到新包的映射、各条处理结论、复核期限、版本偏差和两次扫描间出现或消失的公告。SBOM 比较按 PURL 记录增删和元数据变化，按文件路径记录前后摘要。两次扫描的数据库可能不同。
- 仅当复核表有修复依据、镜像和版本完全匹配、复核期有效且当前扫描不再出现该公告时，才生成 `fixed`。降为低危但仍命中也会重开。其余待查项生成 `under_investigation`。旧记录缺项或源包映射错误会导致验证失败。新增阻断项自动进入待查清单。
- `blocking` 为原始策略阻断的匹配数，`pending_advisories` 为合并历史记录后待查的公告数。两者均须清零。VEX 不覆盖扫描结果，High 例外也不能自动关闭历史待查项。
- v5 签名索引绑定[运行时隔离记录](isolation.md)、[双构建与运行库更新记录](reproducibility.md)、[运行时证据](reachability.md)、复核表、基线及两端的全部证据。离线验证从受信任源码重算文档并比对。复核日期按 UTC 计算，结束日不包含在有效期内，最长 30 天。过期时需重新复核，历史决策可按扫描时点重放。

## 复验命令

先按[离线验证说明](supply-chain.md)准备独立信任根、运行参数和两端原始文件。在对应源码目录执行。

```bash
python3 -I tools/verify_supply.py delivery --root roots.jsonl \
  --revision "$REVISION" --ref "$REF" --run "$RUN_ID:$ATTEMPT" --require-clean
```

退出 0 表示通过依赖检查，1 表示策略阻断，2 表示证据无效、过期或工具失败。正式放行须在 main 上将参数替换为 `--require-release`，只接受 0。

上游更新后，核实两个架构的实际包版本和源包映射，更新 Dockerfile 摘要与复核表，并在 PR 中列出公告来源。重新执行全量工作流，检查新包和异常项，禁止手改生成的 VEX。只有重新独立验签并核实历史遗留项的处置后，才可在单独评审中轮换基线及其摘要。
