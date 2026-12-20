# 推理数据面双向认证与请求授权

[Gateway and broker](https://github.com/Zykis1024/SecureLLM-Infra-Lab/blob/561780d3f846635a203db8f08a9992bf515ff534/app/data_plane.py) · [C++ verifier](../server/channel.hpp) · [Live drill](../integration/modelshield/dataplane.py) · [Evidence checks](../tools/runtime_policy.py)

In consensus mode each gateway proves its workload identity over TLS 1.3. Each generation also needs a short-lived broker grant bound to that connection's client certificate, the selected process and the exact request. The edge retains user authentication, quota and content policy. The paired HTTP benchmark and single-gateway rollout remain isolated baselines.

## 谁能执行一次生成

| 持有者 | 能力 | 限制 |
| --- | --- | --- |
| 健康探针 | 经双向 TLS 读取 /healthz 和 /readyz | 无法读取发布详情或提交推理 |
| 东、西网关 | 校验服务名并读取发布信息，向本侧代理申请授权 | 不持有签发密钥，无权自行放行 |
| 本侧代理 | 在已占位的发布修订号下申请一次授权 | 仅能调用本侧签发服务 |
| 签发服务 | 按有效证书版本和槽位签发授权 | 不能管理发布或访问另一侧密钥 |
| 推理副本 | 校验两侧网关指纹和本槽位的授权 | 不持有其他槽位密钥或 etcd 凭据 |

在[控制面演练](control-identity.md)中使用独立的客户端和服务端 CA。每个副本设置 `--frozen-trust /snapshot --data-slot a`，槽位按实际部署选择 a、b 或 c。/channel 使用独立只读挂载。服务预先打开 update，校验初始凭据并加载信任根，然后应用进程隔离。启动失败时不切换到明文。探针使用独立的 probe.crt、probe.key 和 servers.crt，执行 `/bin/modelshield-server --probe-tls ready 8080`。服务端要求[客户端证书](https://docs.openssl.org/master/man3/SSL_CTX_set_verify/)，关闭会话恢复及票据，最多复用连接 32 次。网关按固定服务名验证 DNS SAN。

1. 网关探测发布信息，检查已批准的清单和发布者。每个进程在启动时生成 32 字节随机 boot 值，旧进程的授权在新进程失效。
2. 网关取得占位后向本侧代理申请授权。代理重新读取清单，并在同一 etcd 事务中校验发布键修订号、占位所有者和随机数、签发标记不存在。写入标记后向本侧隔离签发服务申请授权。释放时按原占位条件同时删除标记。切换后的旧占位无法再申请旧授权。
3. 网关将授权装入内部 X-ModelShield-Grant 请求头。副本先核对清单，再检查实际 TLS 对端的叶证书指纹、请求头唯一性、消息认证码和时间窗口。在加锁的本地缓存中消费随机数之后才进入推理。生成请求从不自动重试。
4. 未发出推理时可以释放占位。结果不确定时保留占位并隔离，按[排空规程](consensus.md)核对。宿主对未上线的副本执行独立预检，持有测试签发权限。预检使用单独生成的短时授权，网关通过标准输入接收，签发密钥留在网关之外。

## 报文与边界

头部为 `ms1.<east|west>.<epoch>.<issued>.<nonce>.<tag>`。epoch 为发布修订号，issued 为整数 Unix 秒。计算 HMAC-SHA256 时，按以下顺序拼接 ASCII 字段，使用单个 LF 分隔，末尾无换行。

```text
ms1.<issuer>.<epoch>.<issued>.<nonce>
POST
/v1/chat/completions
<slot>
<boot>
<manifest>
<client certificate DER SHA-256>
<X-Request-ID>
<X-Timeout-Ms>
<raw request body SHA-256>
```

指纹、摘要、随机数和认证码采用 64 位小写十六进制文本。密钥来自 32 字节随机数，双方直接使用其 64 字节小写十六进制文本作为密钥。进程接受签发秒数与当前秒数之差在 −5 至 +1 的授权。回拨至已观察时间之前时拒绝。每个副本最多保留 4096 个随机数，墙钟超过有效期且单调时钟至少经过 8 秒才清理，满时拒绝新请求。

已签发的授权在窗口内且身份仍获准时可用，副本不会逐请求访问 etcd。一次性消费针对授权，不保证业务请求跨重复提交恰好执行一次。共享密钥意味着持有密钥的副本也能为自身计算认证码。信任宿主、授时、代理及副本，用户身份和内容审核由网关负责。控制面换证与数据面凭据相互独立。[数据面在线换证](workload-identity.md)在退役时拒绝旧身份。外部入口的 TLS 终止不在本实验内。

## 复验

按[联合验收](joint-release.md)运行。每个架构的 joint.json 在 consensus.data_plane 下保存传输拒绝、13 项授权及清单检查、并发响应码和生成计数。双发同一授权必须恰有一次成功和一次 403，审计仅有一次对应生成。另在私网交替采集 20 个新连接和 20 个同一长连接的 /readyz 请求，计时从发请求到读完响应。新连接包含域名解析和握手，复用组先预热，检查始终使用同一个套接字。p95 取升序第 19 个微秒样本。该实验不度量模型推理吞吐量。

v12 索引绑定第 8 版隔离证据和原始记录。离线重算验证字段、修订号、清单、拒绝结果、并发和分位数。测试证书、密钥和授权头均不进入交付物。离线检查依赖可信的现场采集。
