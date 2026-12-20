# 分布式可信控制面与多网关一致性

[Dual gateway drill](../integration/modelshield/consensus.py) · [Gateway implementation](https://github.com/Zykis1024/SecureLLM-Infra-Lab/blob/561780d3f846635a203db8f08a9992bf515ff534/docs/modelshield.md) · [Offline verifier](../tools/runtime_policy.py)

Two gateways share a single release and three inference slots. Admission and promotion serialize through etcd. A controller lease can expire while an inference reservation remains valid. A lost majority blocks new local requests. This is an isolated single-host lab.

```text
127.0.0.1       private admission paths           internal quorum
 gateway        ── control-east ──┐
                                 ├── kv1 + kv2 + kv3
 gateway-west   ── control-west ──┘
      │
 both gateways ── TLS 1.3 + grant ── A(v1)  B(v1)  C(v2)
```

## 信任与切换

1. 复用[滚动升级](rolling-upgrades.md)的签名、加密与 C++ admit 命令。两个独立候选来自同一个可信起点。先校验签名、发布者、模型明文和序号，再将通过校验的只读快照交给控制端。推理副本只加载指定快照，候选 C 必须通过运行时检查、错误摘要拒绝和真实试推理。
2. 控制端通过租约竞争唯一发布权。控制键创建修订号作为隔离令牌。发布事务同时检查节点名、令牌、活动发布修订号和上一轮排空状态。准备时保存的旧状态摘要必须与当前读取一致。新序号和信任状态版本均须递增。运维进程在租约到期后竞争新租约，不自动续约。
3. 网关检查副本元数据和当前状态。准入事务同时比较活动发布修订号与槽位是否空闲。读旧版本后发生切换的请求无法取得旧占位。准入后申请[单次授权](inference-channel.md)，将请求与清单摘要及实际副本绑定，已准入的旧请求可在切换后结束。内部代理无法通过准入接口执行管理命令。
4. 旧版本所有槽位的持久占位均消失后，持有有效令牌的控制端才可提交全局排空记录。还须检查推理进程空闲才能替换副本。进程退出、断网或租约超时均无法证明推理结束。异常占位需隔离相关进程并离线核对。控制端不得用本地指标或超时替代事务。

## 复现与证据

执行[完整联调命令](rolling-upgrades.md)，需要 Docker Compose、非 root 用户、可暂停容器和断开独立网络的本地 Docker 引擎，以及可拉取固定摘要的 etcd 3.6.8 镜像。只对新建项目中核对过身份的容器注入故障。每次演练单独生成临时密钥和实例，结束时销毁实验状态。不要连接现有集群。

| 实验动作 | 必须观察到的结果 |
| --- | --- |
| 停止东侧控制端，等待租约到期，西侧接管 | 西侧可继续推理，旧令牌、冒用新令牌和错误前序摘要均被拒绝 |
| 两侧分别持有 A、B 的测试占位后切换 | 占位冲突、错误释放、旧修订号申请、带两个或一个占位的排空均失败。全部释放后排空只成功一次 |
| 东侧生成 128 token 上限的请求，同时西侧访问唯一新版副本 | 仅东侧实际生成，西侧返回 model_busy |
| 东侧代理与成员网络断开 | 东侧返回 runtime_untrusted，西侧仍能生成，重连后东侧恢复 |
| 暂停首选成员，随后暂停第二个成员 | 仍有多数派时可请求，失去多数派后两侧均拒绝，恢复后两侧只接受新版 |

v12 交付索引绑定每个架构的 joint.json 与第 8 版 isolation.json。[复验](supply-chain.md)独立检查前后集群及三个成员的身份、五个递增修订号、两侧恢复版本、15 个事务判断、34 次请求、五项共识耗时及[双向证书轮换记录](control-identity.md)。请求按 request ID 关联网关审核和三个服务的生成事件。排空测试使用可控的占位记录，真实推理互斥单独测量。

timings_ms 以单次墙钟时间记录接管、提交、排空、两侧依次拒绝及恢复。包括 Docker、进程启动、探测及日志核对开销。接管从停止旧进程前计时，恢复从解除暂停前计时。不能外推为生产延迟分位数。

## 适用范围

etcd 使用[线性一致读取与条件事务](https://etcd.io/docs/v3.6/learning/api/)，通过原生 gRPC 和[双向 TLS](control-identity.md)调用。控制面使用隔离的 Docker 网络与按角色授权的客户端证书。受信宿主、审批目录和控制组件必须完好。没有跨主机容灾或整组存储回滚防护。etcd 仅用于测试，未包含在推理镜像的 SBOM 内。签名证据证明受信工作流记录了这些观察，离线复验无法重现当时的内核状态。
