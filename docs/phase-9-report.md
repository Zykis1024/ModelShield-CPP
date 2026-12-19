# Phase 9 · SecureLLM-Infra-Lab 网关联调

**验收结论**　SecureLLM 的可选本地路由已通过真实 Qwen 模型联调。60 组配对请求的回答摘要及停止原因全部一致。逐组计算的完整响应额外耗时中位数为 10.44 ms，增幅中位数为 3.49%。两仓仍可独立构建。

[网关 PR #35](https://github.com/Zykis1024/SecureLLM-Infra-Lab/pull/35) · [网关适配器](https://github.com/Zykis1024/SecureLLM-Infra-Lab/blob/8202146522ba5badfcbaac6eb1e5da0dbccd9d51/app/modelshield.py) · [内部协议](../contracts/http/v1/README.md) · [原始记录](../experiments/phase-9/observations.json) · [汇总](../experiments/phase-9/summary.json)

## 版本与访问边界

| 对象 | 本次使用的版本 |
|---|---|
| SecureLLM | 公开仓库的 codex/modelshield-gateway 分支，提交 8202146522ba5badfcbaac6eb1e5da0dbccd9d51 |
| ModelShield | Phase 8 的 Linux arm64 0.0.9 候选包，源码 277a0132b3cfb487336fd7302d820a7e9f14acbd |
| 引擎与模型 | [锁定的 Qwen2.5-0.5B-Instruct Q4_K_M](../inference/lock.json)，CPU 两线程，模型发布 ID demo，版本 v1 |
| 运行环境 | Apple M5，Docker Desktop Linux arm64，Engine 29.10.1，Compose 5.8.1，网关 native，HTTP v1 |

原始记录保留两个本地镜像 ID、镜像配置与归档摘要、模型与发布清单摘要、测试脚本摘要、合成请求 ID、结果、计数和耗时。每轮使用新密钥和临时包，发布摘要会随运行变化。运行镜像从已核对的本地 tar 加载，未向公共镜像仓库推送。网关分支的代码、合成测试和部署覆盖文件独立交付，未把模型、密钥或私有服务源码带入公开仓库。

```text
宿主机 127.0.0.1 动态端口
    │
    ▼
SecureLLM 认证 → 限流 → 输入检查 → 显式选择模型
    │                               ├── 省略模型 → Mock
    │                               └── modelshield-local
    │                                      │ 内部 HTTP
    │                                      ▼
    │                              只加载已验证包的常驻服务
    │                                      │
    └── 响应 ← 输出检查 ← 单候选与停止原因 ──┘
```

只有网关映射宿主机端口。模型服务仅连接内部网络。网关不挂载权重和数据密钥。验收期间另有独立测试容器临时加入内部网络以测量直连基线。访问模型服务本身没有用户认证与 TLS，仅适用于可信单机场景。两个容器各自重建，兼容性由 HTTP 契约与固定版本验证。

## 验收证据

按[三仓清单](integration-plan.md)区分测试替身和实际推理。网关测试使用合成身份与消息，模拟云端预算使用隔离账本，没有付费调用。

| 编号 | 结果与证据来源 |
|---|---|
| G01 | 开关默认关闭。合成测试比对默认 OpenAPI 摘要与原始提交一致，未启用的本地请求返回 422。联合部署两个场景的宿主机省略模型请求均由 Mock 处理 |
| G02 | 真实模型返回 stop 与 length，网关保留停止原因。正常包只加载一次 |
| G03 | 合成传输检查所有消息的邮箱替换。真实容器在合成邮箱请求上记录输入 MASK，网关、模型服务和调用端的请求 ID 一致 |
| G04 | 未认证 401、输入拒绝 403、请求流式 422。三次之后通过 readyz 确认推理尝试仍为零 |
| G05 | 用合成后端稳定产生测试邮箱与输出拒绝标记，分别确认替换和 403，各调用一次。真实推理核对每条成功请求的输出审核事件 |
| G06 | 合成测试涵盖 502、503、504、超时取消和无云端回退。真实单槽占用期间第二个请求收到 503 model_busy。客户端断开后两侧事件关联到同一 ID，服务记录 cancelled，随后请求成功 |
| G07 | 真实超长上下文返回 422，已占槽并记一次尝试，未生成回复。角色错误、额外字段、非法输出预算、序列化超限等在网关拒绝 |
| G08 | 同实例启用 Mock、本地和模拟 Flash 或 Pro，只有明确选择模拟云端时发生用量和费用结算。未配置真实外部服务 |
| G09 | 损坏签名后重新启动，服务状态 failed，网关返回 503 model_not_ready，成功加载和推理尝试均为零。默认 Mock 仍可用 |
| G10 | 保留原有 Compose，公开网关本机普通测试 1506 项、增强测试 1524 项通过，均包含 44 个新增测试。增强测试复用了普通用例 |

正常包场景有 **68 次网关本地调用**和 **62 次直连**。其中一次繁忙请求在占槽前拒绝。其余 129 次尝试里有一次上下文超限、一次客户端取消、127 次成功生成。网关本地调用计数在输出审核前采集，最终响应另由 request_completed 记录。断连请求记录的是服务总占槽时间，不能据此推算客户端断开后的恢复延迟。

## 性能实验

同一客户端容器交替请求直连和网关端点，使用相同英文提示，输出上限 16 token，非流式、单并发。先做两组预热，正式测量 60 组，先直连与先走网关各 30 组。每次新建 HTTP 连接，计时覆盖建立连接到读完整个响应体。按请求 ID 与服务日志匹配，检查每组回答摘要及结束原因。

| 完整响应耗时 | 中位数 | P95 | 最大值 |
|---|---:|---:|---:|
| 直连模型 | 305.37 ms | 337.25 ms | 341.95 ms |
| 通过网关 | 316.95 ms | 347.42 ms | 368.70 ms |

每组分别计算网关耗时减直连耗时，以及该差值除以本组直连耗时。两列取中位数得到 10.44 ms 和 3.49%。配对差值的中位绝对偏差为 4.52 ms，先直连组和先走网关组的差值中位数分别为 11.50 和 9.51 ms。P95 使用最近秩法。这个对照包含网络、连接建立、解析、策略处理、审计和推理波动，无法分离单个安全规则的成本。只测了本机 native 模式、短输入和单并发，未评估多租户或持续高负载。

## 复现

在 ModelShield 根目录运行。前两条命令只使用 Python 标准库。真实联调需要 Docker Compose、运行用户可访问的权重和包含 tested=true 的本机架构候选包。使用[Phase 8 交付步骤](phase-8-report.md)准备。若需复现完全相同的服务版本，使用提交 277a013 对应的候选包。网关目录必须干净并检出表中提交，首次构建可能需要联网。

```sh
python3 -I integration/modelshield/report.py experiments/phase-9/observations.json
python3 -I tests/gateway_report.py
python3 -I integration/modelshield/run.py --gateway ../SecureLLM-Infra-Lab \
  --dist dist --pairs 60 --output build/gateway-repeat.json
python3 -I integration/modelshield/report.py build/gateway-repeat.json
```

[驱动脚本](../integration/modelshield/run.py)校验离线包，重建网关并用发布 CLI 生成临时材料，签名后删除发布私钥。它校验网络、镜像身份、网关无文件绑定挂载和端口边界，使用独立 Compose 项目，最终清理容器、网络和临时文件。请使用新的输出路径，运行后保留镜像供复核。[探测客户端](../integration/modelshield/peer.py)不保存对话正文。私有 CI 对已提交的观测记录复算，并检查配对、计数和缺失样本。CI 回放无需访问另一个仓库。

## 下一阶段 · Phase 10 BinaryGuard 契约与综合验收

冻结最终 CLI、server ELF 输入清单及审计结果 schema，定义工具版本、策略摘要、制品摘要和退出码。先用明确标记的测试报告验证通过、策略拒绝、缺件、工具失败、摘要不符与过期报告。BinaryGuard 可用后在相同制品上执行真实审计，归档报告并复验联合部署。当前 binaryguard 保持 pending。
