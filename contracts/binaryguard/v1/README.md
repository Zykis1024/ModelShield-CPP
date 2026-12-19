# BinaryGuard 交付契约 v1

[BinaryGuard 0.5.0 候选](https://github.com/Zykis1024/BinaryGuard/releases/tag/v0.5.0) 的源码提交为 `6ac71b3ad375aca3874f95691a9303a98e3d7d5d`。按工具运行主机选择 [ARM64 锁](lock.json) 或 [AMD64 锁](lock.amd64.json)。两者都可检查两种架构的程序。每把锁记录解包后可执行文件的 SHA-256。运行前另行检查归档来源和压缩包摘要。原始候选的 `pending` 字段不回写。

## 输入与信任边界

- 由受信任的 CI 提供预期 Git 提交，使用干净、隔离、无并发写入的工作目录。工具、门禁源码、依赖、策略与锁文件必须来自审查过的版本。摘要用于关联文件，不能单独证明构建来源。请勿从待检包读取预期提交或工具路径。
- [输入清单](manifest.schema.json)对应 Phase 8 的 `dist/artifacts.json`。路径相对于清单目录，固定为 strip 后的发布 CLI 和推理服务。当前没有单独交付的自有动态库。runtime 文件清单用于核对镜像内容，第三方库只核对库存与依赖范围。新增自有库时需同步扩展策略、清单、报告和覆盖测试。
- [策略](policy.json)规定 Linux arm64 / amd64、角色、动态加载器和依赖白名单。两程序均须检查 PIE、GNU_RELRO 与立即绑定、不可执行栈、无 RPATH/RUNPATH、动态依赖。策略摘要对原始文件字节取 SHA-256，更新策略时同步审阅锁、测试数据与历史证据版本。
- [门禁](../../../tools/release_gate.py)先调用原交付校验器，校验实测记录、源码与模型锁，再用 GNU readelf 读取最终文件并与清单比对。工具运行后复核交付目录、策略、工具和可选联调记录。只读输入和可信执行环境仍由调用者提供。前后核对无法防御已控制宿主机的进程。

## 外部进程

锁文件中 `binaryguard` 为包含三段数字版本 `version` 与受信任发行文件小写十六进制 `sha256` 的对象。使用专用只读工具路径，先核对发行来源。由门禁生成 16 字节随机数，编码为 32 位小写十六进制，传入以下参数。工作目录为私有临时目录，路径均为绝对路径。

```sh
binaryguard audit --manifest "$MANIFEST" --policy "$POLICY" \
  --run-id "$RUN_ID" --output "$NEW_REPORT"
```

[报告 schema](report.schema.json)规定 UTF-8 JSON 结构。[语义校验](../../../tools/guard_contract.py)拒绝重复键、非有限数值、未知字段、超出 128 KiB 的报告和符号链接。要求 `run_type=audit`，工具版本、随机数、清单和策略原始字节摘要完全一致。整数 `created_at` 为本次进程启动与结束之间的 Unix 秒，执行期限 120 秒。门禁不接受用户提交的现成报告。

| 退出码 | decision | 约束与结果 |
|---|---|---|
| 0 | pass | 每个程序恰好出现一次，路径、Build ID、SHA-256 匹配，每项规则均通过 |
| 1 | reject | 同样要求完整覆盖，至少一项拒绝，程序结论与汇总结论逐层重算 |
| 2 | error | 工具报告的 artifacts 必须为空。超时、未锁定工具、输入错误、报告缺失、退出码异常或结论矛盾也按 2 拦截 |

有效报告与 `receipt.json` 存入指定的新目录，目录必须位于交付包之外。收据关联原报告摘要、程序、镜像配置、归档、策略和清单。无效输入以非零退出并输出简短原因。消费端必须检查本次命令成功、`mode=audit`、`binaryguard=pass`、`audited_release=true` 及报告摘要。候选检查返回 0 仅代表预检成功，原始清单始终保留 `pending`。收据为本地验收记录，无签名，不能跨信任边界直接用作发布授权。联合上线还需在同一候选上完成网关复验。

## 调用示例

在 Linux 安装 GNU binutils，用 Python 3.12 环境安装 `jsonschema==4.26.0`。将 `REVISION` 指向受信任的构建提交。运行目录为 ModelShield 仓库根目录。

```sh
python3 -I tools/release_gate.py candidate --schemas --dist dist \
  --revision "$REVISION" --out build/preflight
python3 -I tools/release_gate.py audit --dist dist --tool /opt/binaryguard/bin/binaryguard \
  --revision "$REVISION" --out build/audit
```

仅 `candidate` 可省略 `--schemas`，便于复用已有的离线 Linux 构建镜像。两种模式都强制程序身份、策略、清单与镜像核对。候选预检可同时提供 `--joint` 与 `--gateway-revision`，校验同一候选、同一镜像 ID、网关版本、测试脚本摘要及请求计数，并重新计算配对统计。不同主机导入导致镜像 ID 变化时需单独核实并保留对应运行记录，不要编辑历史摘要。

[模拟夹具](../../../tests/fixtures/binaryguard)使用固定运行号、时间、`run_type=fixture` 和 `0.0.0-fixture`。详见[复验步骤与结果](../../../docs/phase-10-report.md)。


## 同一候选的联合审计

[复验驱动](../../../integration/modelshield/recheck.py) 在已具备历史 ARM64 镜像、权重和网关检出的测试机上运行。它复核镜像 ID、标签、网关提交与原交付包摘要，沿用 Phase 10 请求流程，不构建镜像。先在受控 Linux 主机完成静态审计。再在测试机上执行下列命令，保存原始输出摘要。

```sh
python3 -I integration/modelshield/recheck.py --gateway "$GATEWAY" --dist dist --output build/joint.json
```

由可信调用方提供网关提交、镜像 ID 和本轮采集的观测摘要，在 Linux 门禁执行联合审计。每次调用均生成新的运行号。收据的 `invocation` 保存工具主机架构、运行号、起止时间与退出码。明确使用 `--target-architecture` 防止在流水线中放错包。

```sh
python3 -I tools/release_gate.py audit --dist dist --tool /opt/binaryguard/bin/binaryguard \
  --revision "$REVISION" --target-architecture arm64 --joint build/joint.json \
  --gateway-revision "$GATEWAY_REVISION" --gateway-image "$GATEWAY_IMAGE_ID" \
  --joint-sha256 "$OBSERVATIONS_SHA256" --out build/fresh-joint-audit
```

仅有静态审计时收据中的 `joint` 为空。联合验收须检查该字段，禁止用另一个目标架构的观测补齐。保留的历史记录仅供复核，不能代替可信环境中的新运行。
