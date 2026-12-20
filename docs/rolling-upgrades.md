# 可信故障恢复与安全滚动升级 · Trusted rolling upgrades

[Gateway pool](https://github.com/Zykis1024/SecureLLM-Infra-Lab/blob/561780d3f846635a203db8f08a9992bf515ff534/app/replica_pool.py) · [部署控制与演练](../integration/modelshield/rollout.py) · [信任状态](publisher-trust.md) · [证据重放](../tools/runtime_policy.py)

One gateway worker routes to three isolated replicas. A trusted controller stages a signed release against a private copy of the deployment state. Only a successful promotion changes the active manifest. Already admitted requests may finish on their original replica. If no replica matches the new release, the gateway returns 503 until that release is available again.

## 谁决定版本

| 角色 | 可见内容与权限 |
| --- | --- |
| 控制端 | 在服务容器外运行，独占编排项目。只有管理命令能写正式信任目录 |
| 推理副本 A、B、C | 各自只读挂载模型包、公钥、数据密钥和已批准的快照。继续使用 2 核、2 GiB、私有网络与两层 seccomp |
| 单进程网关 | 只读挂载正式信任目录。部署时独立固定模型和实例标识。无权读模型、密钥、控制端或 Docker 套接字 |

本实验使用相同的 Qwen 权重分别签发序号 1 和 2，覆盖模型包滚动更新。两个版本共用同一个已审计的运行镜像。不同包的输出可能相同，验收按请求 ID 核对网关审计中的版本和具体容器的生成记录。

## 切换规则

1. 从正式状态复制快照，在私有副本上运行 admit。验证签名、公钥归属、撤销记录、发布序号、密文摘要与末尾认证。保留正式状态摘要和候选清单摘要。
2. 用 `--frozen-trust /snapshot` 与 `--payload-sha256` 加载快照中已接受的精确版本。快照挂载须只读，目录权限 0700，状态文件 0600，属主为服务用户。副本没有写锁或恢复许可。服务完成加载并通过运行时检查后才暴露内部 /releasez。
3. 正常流量只进入正式清单匹配的副本。控制端验证容器边界、检查点、错误摘要拒绝和一次真实试推理，再在正式目录执行下列命令。两个摘要取自预检，不能在冲突后直接重填。

```sh
modelshield-cli promote "$PACKAGE" "$PUBLIC_KEY" "$DATA_KEY" "$SCRATCH" \
  "$MODEL_ID" "$VERSION" "$AUTHORITY" "$BASE_STATE_SHA256" "$CANDIDATE_MANIFEST_SHA256"
```

4. 提升时重复验证整个包。解密前和提交时两次检查摘要。最终检查在目录锁内进行，要求序号严格递增，由 fsync 和 rename 提交状态。操作中断后先读 trust-status 决定是否已生效。检测到并发修改时重新预检。已切换的状态不能由旧包的普通加载覆盖。
5. 网关每次并发探测三个固定地址，然后读正式状态并在同一个事件循环中占用空闲槽位。请求携带已接受的 X-ModelShield-Manifest，服务拒绝缺失、重复或不匹配的值。成功响应须回显该摘要。已发送的推理不自动重试。等待旧槽位 securellm_pool_active 为零并确认服务空闲，超时终止本轮操作。逐个重建副本，每次均复验身份和试推理。
6. 崩溃恢复要求容器属于本项目、镜像 ID 匹配、异常退出且目标仍是当前正式版本。重新创建后再核验正式状态。整个升级不使用紧急回滚许可。确有需要时只能走单独的[管理员恢复流程](publisher-trust.md)。

## 复现与读数

按[构建说明](commands.zh-CN.md)准备通过 smoke 验收的本机 dist、锁定权重、Docker Compose 和干净网关检出目录。使用非 root 用户并保证足够的 Docker 内存及临时磁盘。演练会创建短期密钥、密封包和随机命名项目，主动终止该项目中的测试进程、收紧测试配额并重启测试网关，最后回收临时环境。输出路径必须尚不存在。

```sh
git clone https://github.com/Zykis1024/SecureLLM-Infra-Lab.git build/rolling-gateway
git -C build/rolling-gateway checkout --detach 561780d3f846635a203db8f08a9992bf515ff534
python3 -I integration/modelshield/current.py --dist dist --gateway build/rolling-gateway \
  --revision "$(git rev-parse HEAD)" --output build/rolling-result.json
python3 -I tests/isolation.py
```

v12 交付索引绑定两端 evidence/joint.json 及 isolation.json 的 rollout 字段。顺序核对 13 次业务请求，其中 11 次成功，两次在唯一新版副本离线时必须返回 503，分别覆盖网关重启前后。旧副本此时仍可在隔离网络内通过指定摘要试推理。drained 是提升前已接收的请求。实际生成可能早于提交结束，另有[确定性的并发测试](https://github.com/Zykis1024/SecureLLM-Infra-Lab/blob/561780d3f846635a203db8f08a9992bf515ff534/tests/test_replica_pool.py)保持旧请求直到新请求完成。

| timings_ms | 计时范围 |
| --- | --- |
| failover | 终止旧 A 的命令开始，到经 B 取得首个成功响应 |
| recovery | 同一起点，到 A 重建并完成身份、隔离和试推理检查 |
| promotion | 最终候选预检、重新验包、原子提交和状态回读 |
| drain | 网关与副本的排空确认，包含探针开销 |
| replacement | 网关重启与拒绝旧版后，从新版重建开始到新版首个成功响应 |

每项是单次实验的墙钟耗时，包含控制命令开销。不能据此推断生产可用性或零停机。正式状态切换后只有一个新版副本时，故障可能暂时中断服务。此时优先阻止旧版本重新接收流量。

## 边界

控制端是单机 Python 编排组件，由联合验收调用，无常驻后台守护进程。仅供可信宿主、可信私有网络与单进程网关使用。网关状态校验和用于发现损坏，依赖操作系统保护正式目录。清单回显无法替代传输层身份认证。完整磁盘回滚、宿主遭控制、跨主机共识、多网关全局排空及外部告警投递不在覆盖范围内。模型服务的内部接口不得对外发布。
