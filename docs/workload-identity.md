# 工作负载身份签发与在线轮换

[宿主签发器与演练](../integration/modelshield/workload.py) · [推理进程](../server/workload.hpp) · [隔离签发服务](https://github.com/Zykis1024/SecureLLM-Infra-Lab/blob/561780d3f846635a203db8f08a9992bf515ff534/app/grant_vault.py) · [离线复验](../tools/runtime_policy.py)

The single-host issuer renews two gateway and three replica identities together. Each side has an isolated software signer. The gateway fixes its client certificate before requesting a grant. The replica selects its own certificate at each handshake and checks membership again on protected requests, including those on established connections.

## 运行方式与职责

使用[联合验收](joint-release.md)中固定的网关提交、镜像和模型，随双网关演练启动。控制器只接受部署清单中的固定工作负载，按预设用途生成 P-256 私钥及叶证书。客户端使用网关 URI SAN，服务端使用服务 DNS SAN 和本机探针 IP。数据面 CA 私钥保留在临时宿主目录，所有容器均不可见。实验结束后清理。

- 轮换对象为东、西网关客户端、三个推理服务端和六份按侧别及槽位隔离的 HMAC 授权密钥。工作负载叶证书按 900 秒租期签发，开始时间回拨 5 秒容忍轻微时差。控制器在到期前 300 秒续签。
- 每侧的 vault 只连接专用内部网络，只读挂载自己的签发材料。代理使用独立 CA 的双向 TLS、固定叶指纹和 URI SAN 调用本侧签发服务。网关和代理没有原始授权密钥。签发服务只接受结构化授权请求，不能管理发布状态。代理负责检查当前发布和占位事务。
- 叶证书 SHA-256 指纹作为客户端密钥版本。每次推理在申请授权前固定 TLS 上下文。同一请求的签发和发送使用同一身份。授权仍受[单次消费与时效检查](inference-channel.md)约束。

## 切换条件

| 状态 | 可以接收的身份 | 下一步 |
| --- | --- | --- |
| 稳定 | 当前一代 | 到期前生成候选凭据和独立密钥 |
| 等待确认 | 所有副本仍接受旧客户端，已更新副本也接受新客户端 | 分别检查三个副本实际握手证书、/workloadz 修订号、指纹及重叠状态 |
| 双代并存 | 新旧客户端、签发密钥和已建立的会话 | 先让两侧签发服务接受双代，再原子更新每个网关的选择器，至少等待 12 秒 |
| 退役 | 仅新一代 | 停止签发旧代授权，刷新副本并逐个确认，清理旧网关目录 |

控制器以单写者运行。每次尝试复用已准备的候选版本。签发失败、写入中断或确认不齐时保持现有可用身份，记录失败并重试。更新文件只有宿主能写入。副本在 seccomp 封闭前打开 /channel/update 并加载独立的更新认证密钥与信任根。宿主必须原地写入同一文件，重命名会让已打开的描述符继续指向旧文件。

更新上限 16 KiB，前 32 字节为后续 JSON 的 HMAC-SHA256。进程校验槽位、单调修订号、证书链、服务名、有效期、私钥匹配和两侧指纹及密钥唯一性。验证通过后才在锁内替换只读快照。[OpenSSL 证书回调](https://docs.openssl.org/3.0/man3/SSL_CTX_set_cert_cb/)为新的握手选择叶证书。每次授权都会重新检查本端和对端证书有效期及当前成员关系。旧连接不会自动获得新身份，已在生成中的请求可完成。

## 如何判断轮换成功

演练提前触发续签调度，TLS、授权和 12 秒重叠期仍使用真实时钟。它先让签发 CA 暂时离线，再让一个副本收到错误认证码，验证两个副本更新时第三个仍能处理推理。随后提交私钥不匹配以及已过期的候选，均须保留原版本。在真实推理繁忙时恢复控制循环，验证两侧新请求、旧连接及旧证书撤销、错误授权密钥、旧修订号回放、单侧签发服务故障及恢复。记录容器启动时间和进程 boot 标识，检查模型发布修订号保持一致。

v12 交付索引绑定第 8 版隔离证据。consensus.workload 包含十个新旧指纹、三副本进程标识、拒绝记录和切换耗时。计时从自动重试开始，包含副本确认与容器调用。退役耗时包含重叠窗口。Prometheus 监控网关叶证书到期、续签失败和准入授权失败。详见[网关运维说明](https://github.com/Zykis1024/SecureLLM-Infra-Lab/blob/561780d3f846635a203db8f08a9992bf515ff534/docs/modelshield.md)。

## 运维边界

该实验信任宿主、签发服务、系统时间和每个副本所持的对称密钥。宿主可接触全部秘密，未接入硬件 KMS。副本修订号在进程内防回退，原控制循环使用内存状态。后续[双控制器接管](issuer-recovery.md)添加持久检查点、选主和回滚检测。引导证书、探针、控制面和根证书有各自的有效期。若在续签前身份已失效，保持拒绝并从受信环境重新配置。演练验证给定请求和故障下的连续性，不能据此推断生产可用性。
