# Phase 10 · BinaryGuard 契约与综合验收

**结论**　可交付 0.0.9 开发候选。最终文件与镜像复核覆盖两个 Linux 架构，网关与真实模型联合复测覆盖 ARM64。BinaryGuard 尚无可锁定的发行文件，正式审计命令返回 2，理由为 `binaryguard_unpinned`。未签发通过凭证，未发布正式版本。

## 核对了哪些文件

复用 [Phase 8](phase-8-report.md) 的交付包，构建提交为 `277a0132b3cfb487336fd7302d820a7e9f14acbd`。本次增加外部校验脚本，未改动 SDK、模型服务、网关或原候选包。独立 CI 会用触发提交重建 AMD64 包，其摘要与下面的历史候选分开记录。

| 证据 | 真实检查 | 边界 |
|---|---|---|
| [ARM64 收据](../experiments/phase-10/arm64.json) | 发布 CLI、服务、镜像、容器验收记录、联调统计 | 与下方运行记录逐项关联 |
| [AMD64 收据](../experiments/phase-10/amd64.json) | 发布 CLI、服务、镜像、容器验收记录 | 本轮没有 AMD64 双仓推理 |
| [模拟结果](../experiments/phase-10/simulation.json) | 3 种正常报告结构和 6 种不合规输入 | 全部使用 fixture，无真实审计 |
| [测试入口](../tests/binaryguard_contract.py) | 12 项测试，含 schema、进程返回值、过期、重放、覆盖与跨版本错配 | 离线执行，外部工具调用用替身验证 |

[门禁](../tools/release_gate.py)核对清单和文件集合、ELF 架构、镜像配置与单层库存，确认镜像内服务与包内服务一致，发布 CLI 留在镜像外。复核实测记录中的正常启动、坏签名、错误版本约束、密钥权限错误。然后用 GNU readelf 独立读取 Build ID、解释器、依赖和加固标志。检查期间不启动候选程序。

AMD64 服务的 NEEDED 多列出了 `ld-linux-x86-64.so.2`。按目标架构和角色约束依赖，并核对实际解释器。不能用两架构完全相同的字符串列表作为判定标准。[拒绝测试](../tests/gate_candidate.py)在两架构副本各运行一次，分别拒绝了错误提交、未锁定工具、伪造 Build ID、漏报依赖、未批准依赖。后三种情形都重算了 SHA256SUMS。两次独立生成的同架构收据逐字节一致。

## 双仓实测

在两个干净的本地源码副本中运行[驱动](../integration/modelshield/run.py)。网关为 `8202146522ba5badfcbaac6eb1e5da0dbccd9d51`，ModelShield 使用上面的原始归档。Docker 29.10.1、Compose 5.8.1、Linux ARM64、Qwen2.5-0.5B-Instruct Q4_K_M、CPU 两线程、最多 16 个输出 token，HTTP v1 非流式。两对预热后交替交换直连与网关的先后顺序。60 对响应摘要全部一致。

| 完整请求 | 中位数 ms | P95 ms | 最大值 ms |
|---|---:|---:|---:|
| 直连 | 296.30 | 306.60 | 307.47 |
| 网关 | 307.65 | 318.29 | 327.55 |

逐对计算网关减直连，差值中位数 **9.64 ms**，相对差中位数 **3.18%**，差值的中位绝对偏差 2.23 ms。直连先发与网关先发两组差值中位数分别为 10.05 和 9.51 ms。直接相减两列中位数会丢失配对关系。单机短请求只反映本轮工作负载，不能据此判断线上容量或断言相对上一轮有性能提升。

[脱敏观测](../experiments/phase-10/joint.json)包含合成请求 ID、结果摘要、计数与耗时。正常实例加载 1 次，共尝试 129 次，成功生成 127 次，另有一次断连取消与一次上下文超限。坏签名实例返回 503，成功加载和推理尝试均为零。临时容器、隔离网络与打包材料由驱动清理，镜像留作复验。

| [联合用例](integration-plan.md) | 本轮证据 |
|---|---|
| G01–G04 | 默认 Mock、真实 stop / length、脱敏事件、跨服务 ID、401 / 403 / 422 |
| G05–G07 | 输出审核事件、单槽忙 503、断连和恢复、上下文超限。合成输出拒绝与网络错误矩阵沿用 [Phase 9](phase-9-report.md) |
| G08–G10 | 重跑坏签名与默认 Mock。计费隔离、网关全量回归等沿用 Phase 9，未在本轮重复运行 |

## 如何复验

在仓库根目录，用 Python 3.12 与 jsonschema 运行契约单测。后两条离线回放只依赖标准库，不需要权重或 Docker。

```sh
python3 -m venv build/contract-env
build/contract-env/bin/python -m pip install jsonschema==4.26.0
build/contract-env/bin/python -I tests/binaryguard_contract.py
python3 -I tests/binaryguard_contract.py --replay | cmp - experiments/phase-10/simulation.json
python3 -I integration/modelshield/report.py experiments/phase-10/joint.json
```

在有 GNU readelf 的 Linux 上，使用受信任的候选提交与对应的已验收 dist。以下示例指向本次旧版 ARM64 包和原始记录。换用新包时必须同步变更预期提交并重新采样，或先省去两个联调参数。输出目录每次都要新建。

```sh
REVISION=277a0132b3cfb487336fd7302d820a7e9f14acbd
GW=8202146522ba5badfcbaac6eb1e5da0dbccd9d51
build/contract-env/bin/python -I tools/release_gate.py candidate --schemas \
  --dist dist --revision "$REVISION" --out build/check-arm64 \
  --joint experiments/phase-10/joint.json --gateway-revision "$GW"
python3 -I tests/gate_candidate.py dist
```

macOS 可复用本地构建时留下的 Linux builder 镜像。它不包含在运行归档中。先设置上述两个提交变量。

```sh
mkdir -p build/gate
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
  --user 10001:10001 -v "$PWD:/work:ro" -v "$PWD/build/gate:/evidence" -w /work \
  --entrypoint python3 modelshield:0.0.9-277a0132b3cf-builder \
  -I tools/release_gate.py candidate --dist dist --revision "$REVISION" \
  --joint experiments/phase-10/joint.json --gateway-revision "$GW" --out /evidence/arm64
```

要重新采样，按 [Phase 9 准备环境](phase-9-report.md#复现)，使用固定提交的干净网关副本和已校验模型。运行后把新文件传给 `--joint`。每次使用新的测试密钥，模型包摘要与请求 ID 会变化。

```sh
test "$(git -C ../SecureLLM-Infra-Lab rev-parse HEAD)" = "$GW" &&
python3 -I integration/modelshield/run.py --gateway ../SecureLLM-Infra-Lab \
  --dist dist --pairs 60 --output build/joint-repeat.json
```

[CI](../.github/workflows/ci.yml)每次执行契约和原始数据回放。手动触发或提交标记 `[container]` 时，另建 AMD64 候选并运行真实容器验收，压缩解压后再验证，单独保存预检收据。未配置正式发布任务。未来按 [v1 契约](../contracts/binaryguard/v1/README.md)核验并锁定 BinaryGuard，在相同文件上留存真实报告，验证错架构与工具故障，再对已审计制品复跑 G01–G10。

## 五分钟演示提纲

| 时间 | 操作与要点 |
|---|---|
| 0:00–0:40 | 画出发布端、运行端和网关，说明签名私钥与解密密钥的分工，不展示密钥内容 |
| 0:40–1:40 | 打开 joint.json 的 valid，展示连续成功请求、加载次数和推理计数 |
| 1:40–2:30 | 切换到 invalid，对照 503 与两个零计数，说明失败发生在引擎之前 |
| 2:30–3:35 | 按请求 ID 讲解输入拒绝、脱敏、繁忙和断连恢复，区分合成证据与真机观测 |
| 3:35–4:20 | 对比 [Phase 7](phase-7-report.md) 启动与常驻数据，再复算本轮配对延迟 |
| 4:20–5:00 | 展示收据中服务摘要，回放模拟拒绝，解释为什么候选通过仍保留 pending |

三个设计取舍值得复盘。使用同一文件句柄交给引擎减少重复打开，代价是要管理临时明文的生命周期。单槽推理简化隔离和取消，繁忙时需要客户端处理拒绝。审计记录单独归档保留了原始候选摘要，代价是消费方必须核对两份文件的关联。

**可用于简历的实测素材**

- 实现 C++20 加密模型加载与非流式推理服务，接入独立网关。ARM64 实测 60 对响应摘要一致，网关额外延迟中位数 9.64 ms，坏签名实例推理尝试为零。
- 为 Linux 双架构交付包实现 ELF、镜像库存和报告契约校验，覆盖四个最终可执行文件，每架构验证五种拒绝路径，接入 GitHub Actions。

## 下一阶段 · Phase 11 集中学习、源码精读与面试复盘

从一次成功请求和一次坏签名请求反向追踪源码。手画 RAII 与文件所有权、验签与解密、llama.cpp 上下文、超时取消和网关错误映射。复算启动成本与配对延迟，演练五分钟演示和面试追问，区分已实测、模拟和待验证的能力。
