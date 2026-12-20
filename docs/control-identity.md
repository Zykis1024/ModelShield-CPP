# 控制面身份、权限与证书轮换

[Gateway implementation](https://github.com/Zykis1024/SecureLLM-Infra-Lab/blob/561780d3f846635a203db8f08a9992bf515ff534/docs/modelshield.md) · [Issuance and drill](../integration/modelshield/identity.py) · [Release verifier](../tools/runtime_policy.py)

The control plane uses TLS 1.3 with client certificates. A broker can reserve inference slots but cannot publish models. The lab rotates both ends of a live admission channel, rejects a revoked client on its original connection and checks that the model revision stays fixed.

## 信任边界

| 通道 | 验证方式 | 授权范围 |
| --- | --- | --- |
| 网关到本侧代理 | 服务端 DNS SAN、客户端唯一 URI SAN、有效期与叶证书指纹 | 读当前状态、申请和释放占位、申请一次性推理授权 |
| 代理到 etcd | 客户端证书通用名映射独立用户，服务端 DNS SAN | 读本模型发布状态和两侧占位，只写本侧占位 |
| 短时发布进程到 etcd | 独立 operator 身份 | 读占位，读写本模型的选主、初始化、发布和排空键 |
| etcd 成员间 | 单独的对等签发根，每个成员单独的密钥和 DNS SAN | 三成员集群内部通信 |

[etcd 的双向 TLS](https://etcd.io/docs/v3.6/op-guide/security/)和[角色权限](https://etcd.io/docs/v3.6/op-guide/authentication/rbac/)分别负责身份验证与键空间授权。实验从已固定摘要的成员镜像提取 etcdctl，通过原生 gRPC 请求，关闭 HTTP 网关。客户端连接不带管理员密码。成员状态检查通过三次线性一致读取比对集群 ID、成员 ID 和 Raft 任期，普通代理无需管理权限。

## 复现

按[滚动升级指南](rolling-upgrades.md)的命令运行完整联调。额外需要 OpenSSL 3、Docker 引擎与本机一致的 Linux CPU 架构，以及可供非 root 用户执行的工作目录。macOS 上先将 Homebrew 的 openssl@3 加入 PATH。默认不对外映射控制端口。禁止复用已有集群、真实私钥或生产数据目录。

实验临时签发控制面凭据，销毁控制面签发私钥后先启动三个成员。一次性 root 容器创建用户和精确授权，确认启用后销毁 root 凭据。仅在完成初始化后启动应用。每个容器只读挂载自己的凭据。常驻代理没有发布快照目录、发布私钥或 Docker 套接字。运维命令由临时容器单独运行。

## 如何检验轮换

1. 用缺失、过期、外部签发和另一侧客户端证书访问东侧代理，检查不同层次的拒绝。错误服务名必须触发主机名验证错误。请求头不能提供客户端身份。
2. 在新凭据尚未就绪时切换客户端选择文件。东侧必须拒绝请求，西侧仍可生成。恢复原有有效代次后东侧重新可用。
3. 为新旧证书设置重叠窗口。旧客户端申请占位，新客户端使用同一网关身份和原随机数释放。受信宿主通过原子重命名发布代次。网关和代理进程均保持运行。
4. 移除旧客户端指纹，在原 TLS 连接以及新的握手连接上分别验证 HTTP 403。回放旧版客户端配置时网关返回 503。随后切回新版并确认推理恢复。
5. 网关先信任两代服务端签发根，代理切换服务证书，再移除旧根。核对握手中的新旧指纹，验证只信任旧根的客户端拒绝新服务端，新信任包也拒绝旧服务端。结束时发布修订号必须保持不变。

跨侧写入、常驻代理发布、代理列出用户、跨模型读取和发布进程写占位必须收到 etcd 明确的权限拒绝。连接超时无法代替此证据。网关指标 securellm_control_connection_denials_total 覆盖连接失败与身份拒绝，需结合审计记录定位原因。

## 交付与限制

v12 索引绑定第 8 版 isolation.json 及原始 joint.json。每个架构含 12 次共识、7 次控制面、9 次[工作负载轮换](workload-identity.md)和 6 次[控制器接管](issuer-recovery.md)请求。复验覆盖 5 项权限拒绝、16 项身份观察、4 个不同的叶证书指纹和既定发布修订号。switch_ms 统计切换客户端到释放旧占位并完成推理核验，revoke_ms 统计撤销到确认原会话收到拒绝，server_ms 统计切换服务证书到移除旧根并完成推理核验。计时包含容器和日志检查开销，单次数据不代表线上延迟。

[验签](supply-chain.md)用于验证受信构建任务产生的证据。临时密钥、证书与管理员身份不进入交付包。实验信任宿主、系统时钟与签发流程，仅轮换网关客户端和代理服务端。未实现 etcd 集群换根、通用 CRL 或 OCSP 服务、跨主机容灾。[推理数据面单独轮换](workload-identity.md)。生产集群需要另行设计长期签发、续期与管理员恢复流程。
