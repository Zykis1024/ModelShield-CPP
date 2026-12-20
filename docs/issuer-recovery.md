# Identity controller recovery · 身份控制器恢复

Two host processes contend for one renewable etcd lease. Only the elected controller
may advance the encrypted journal. A replacement replays the committed generation
even after a partial gateway switch. This drill tolerates a process loss on a trusted
host with intact key material. It does not provide cross-host disaster recovery.

[Controller](../integration/modelshield/issuer_ha.py) · [Journal](../integration/modelshield/checkpoint.py) · [Drill](../integration/modelshield/failover.py) · [Verifier](../tools/runtime_policy.py)

## 一次续签如何恢复

在[工作负载轮换](workload-identity.md)完成后，停止原控制循环，在相同三副本、双网关和三成员 etcd 上接管。宿主控制器通过两个独立的只读客户端容器调用 etcdctl。每个客户端只有自己的 mTLS 材料。签发角色只读本部署 release，可读写 identity/。临时运行目录由宿主独占。仅允许一个部署管理器初始化，禁止同时运行旧版签发器。

1. 在本机排他文件锁内读取线性一致的 head。用 8 秒租约竞争 leader，续期替换租约并保持键的创建修订号。每次提交比较 leader 创建修订号、持有者、release 修订号、旧 head 修订号和新日志键不存在。失去多数派时不推进，已有凭据仍受有效期和正常准入约束。
2. 将含三份副本更新密钥、叶证书、私钥和授权材料的状态封装为 AES-256-GCM 密文。每次使用独立随机 96 位 nonce，关联数据绑定集群、部署路径、发布修订号及记录类型。先同步主备文件及目录，再通过[etcd 事务](https://etcd.io/docs/v3.6/learning/api/)同时更新 head 和序列日志，最后同步本机加密高水位。etcd 中仅写入控制元数据及密文摘要。
3. 在生效前核对日志条目与高水位。仅接受原摘要及原修订号，或修订号增加且序号恰好加一、父摘要匹配的已提交状态。后者覆盖提交成功但本地尚未确认的窗口。任一副本损坏时按相同摘要修复。两个副本都失效、密钥丢失、记录被替换或高水位异常时停止，禁止回退到旧代或自动新建信任根。
4. 先持久化候选，再更新三个副本并验证新握手。双代密钥环就绪后逐侧切换客户端，记录重叠状态。接管者重用相同凭据和更新修订号。保留至少 12 秒重叠期，进程重启后保守地重新计时。持久化退役意图后移除旧代，确认三个副本均已更新，再提交稳定状态并清理历史密文。

| 已提交状态 | 副本修订号 | 进程退出后的动作 |
| --- | --- | --- |
| stable | 3 | 等待续签窗口，演练提前触发 |
| prepared | 3，可能已部分写入 4 | 重放相同更新，完成两侧切换 |
| overlap | 4 | 重新等待重叠期 |
| retiring | 4，可能已部分写入 5 | 幂等完成撤销及清理 |
| stable | 5 | 保留本代主备和高水位 |

文件锁覆盖每次协调，包括外部写入。租约只能约束 etcd 事务，文件更新与共识提交无法原子完成。失联时已经开始的写入可能完成。旧进程在锁内挂起会阻止接管，应先由宿主监督器终止故障进程。进程退出释放文件锁，继任者重放已提交意图。密钥文件和高水位位于独立目录，仍与数据共享宿主故障域。宿主、时间、CA、控制器及其文件系统必须可信。整体快照同时回退、宿主失陷或磁盘丢失超出演练范围。

## 复验与处置

本机需要 Python 3.11+ 和 [cryptography](https://cryptography.io/en/latest/hazmat/primitives/aead/)。Ubuntu CI 使用 python3-cryptography。仅宿主控制器和测试需要该依赖。运行下列命令检查损坏、缺失、分叉、回放及证据篡改。

```sh
python3 -I tests/issuer_recovery.py
python3 -I tests/isolation.py
python3 -I tests/joint_gate.py
```

[联合验收](joint-release.md)先断开一个签发客户端网络，再在候选提交后和只切换东侧后分别强制退出进程。第一次退出后额外破坏主副本。检查同名旧任期和旧 head 写入被拒绝、旧指针不能恢复、进程 boot 标识和模型修订号未变。六个指定请求均须实际生成。覆盖离散观测点，不能推出连续可用率。

v12 交付索引绑定第 8 版隔离报告及原始 joint.json。consensus.failover 包含三个任期、五条密文摘要和事务修订号、修复及重放标识、前后证书指纹、拒绝结果及两次接管毫秒数。计时从父进程观察到退出至新主当选，含租约等待和调度，第二次还包含切换中途的请求检查。完整恢复另需重放和重叠期。离线复验依赖受信现场采集。

恢复前先停写，保留原目录和日志，核对集群、发布修订号与最后一次可信提交。只可使用与 head 一致的认证备份。若高水位、CA 或密钥无法可信恢复，应隔离旧部署并从受信环境重新配置。不得手改高水位、复制旧密文覆盖当前版本或在同一作用域重新初始化。演练结束后清理整个临时部署。
