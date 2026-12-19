# ModelShield 内部 HTTP v1

仅提供本机或受控容器网络内的单模型、单候选、非流式文本生成。模型从受保护包加载，API 不接受模型文件路径、密钥、后端地址、工具调用或云端参数。客户端只需使用逻辑模型名 `modelshield-local`。本接口是独立的内部子集。

## 运行

首次构建和一次性演示见[仓库首页](../../../README.md)。已有发布包时，使用部署方指定的模型 ID、版本、公钥和数据密钥。创建独立且归当前用户所有的 0700 目录作为临时目录。以下命令仅展示参数，路径和发布信息需匹配实际配置。

```sh
build/inference/modelshield-server release.mspkg \
  --public-key keys/publisher.pub.pem --data-key keys/release.key \
  --scratch runtime-private --model-id demo --model-version v1 \
  --port 8080 --threads 4 --ctx 1024 --max-tokens 128 --timeout-ms 15000
```

| 参数 | 默认值和范围 |
|---|---|
| `--port` | 8080，0 由系统分配。镜像健康检查固定使用 8080 |
| `--listen` | 默认 loopback 绑定 127.0.0.1。internal 绑定 0.0.0.0，仅供隔离容器网络使用 |
| `--threads` | 4，范围 1–32，控制模型 CPU 线程 |
| `--ctx` | 1024，范围 64–8192，不能超过模型训练上下文 |
| `--max-tokens` | 128，范围 1–2048，必须小于上下文 |
| `--timeout-ms` | 15000，范围 1–120000，计时起点为获得推理槽 |
| `--max-mib` | 1024，范围 1–65536，限制明文权重大小 |
| `--metrics` | 0 或 1，默认 0。启用时仅向进程标准输出追加耗时、token 数、初始 KV 位置和进程资源计数，HTTP 响应不变 |
| `--payload-sha256` | 可选，指定从可信渠道取得的密文 SHA-256 |

容器使用[独立内部网络](../../../deploy/compose.yaml)，无端口映射。internal 本身不实施访问控制，能连接此服务的进程均可发起请求。请勿在公网、宿主机网络或共享不可信网络中启用。用 `modelshield-server --probe live 8080` 或 `--probe ready 8080` 从同一网络命名空间探测回环地址，成功退出 0，不可用退出 1，参数错误退出 2。镜像健康检查以 ready 为准。

## 调用约定

| 方法与路径 | 含义 |
|---|---|
| GET `/healthz` | 存活返回 200 和 `{"status":"live"}`。加载失败也可存活 |
| GET `/readyz` | ready 返回 200，其余状态 503。返回 status、busy、loads、attempts |
| POST `/v1/chat/completions` | [请求](request.json) · [成功响应](response.json) · [未就绪响应](unavailable.json) |

`loads` 统计成功加载的模型数。`attempts` 统计已取得推理槽的请求，包含随后 token 超限或被取消的请求。繁忙时仍然就绪，新推理请求会被拒绝。加载失败后保持 failed 供排查，修正配置后重新启动。

- 只接受无查询串的路径。POST 使用 `application/json` 或 `application/json; charset=utf-8`，不接受 Content-Encoding。请求体上限 128 KiB。字段名不可重复，不接受额外字段。
- `model` 和 `messages` 必填。消息共 1–32 条，每条仅含 role 和 content。可有一条起始 system，随后 user 与 assistant 轮流出现，最终为 user。内容去除首尾 ASCII 空白后为 1–4096 个 Unicode 码点，不允许 NUL。
- `stream` 可省略，若提供只能是布尔 false。`max_tokens` 可省略，若提供须为 1 到部署上限的整数。应用聊天模板后，输入 token 与预留输出之和不得超出上下文。
- `X-Request-ID` 可选，建议使用网关生成的不含个人信息的标识，最多 64 个 ASCII 字母、数字、下划线、点或短横线。未提供时生成进程内序号。响应头回传 ID，推理日志包含该值。禁止使用凭据或对话内容作为 ID。
- `X-Timeout-Ms` 可选，只允许缩短服务端配置的生成预算。消费端的网络等待时间应留出解析、取消和响应写入余量。连接中断与停机均请求取消。CPU 批次内用回调检查取消状态，套接字轮询最小间隔 5 ms。实际回收时间还受计算节点耗时和线程调度影响。客户端请等到响应完成后再关闭连接。
- 成功时返回一个 assistant 回复，`finish_reason` 为 `stop` 或 `length`。不保存上一轮对话，多轮历史由调用者显式提供。错误仅含固定 code 和 message。网关不得在错误时自动转发到云端。

| HTTP 状态 | 常见 code | 含义 |
|---|---|---|
| 400 / 404 | invalid_json、invalid_target、not_found | JSON 或路径不符合约定 |
| 413 / 415 | body_too_large、unsupported_media_type | 体积或媒体类型不符合约定 |
| 422 | invalid_request、invalid_input | 请求字段、角色顺序、输出上限或上下文预算不合法 |
| 503 | model_not_ready、model_busy、generation_cancelled | 加载未完成、加载失败、推理槽被占用或生成被取消 |
| 504 | generation_timeout | 生成预算已耗尽 |
| 500 | inference_failed、internal_error | 内部错误，不返回引擎诊断信息 |

这里是模型服务的内部状态码。面向外部用户的认证、内容审核、错误转换和预算管理由后续网关联调实现。网络队列满、连接断开或解析层提前拒绝时，客户端可能拿不到应用层 JSON。
