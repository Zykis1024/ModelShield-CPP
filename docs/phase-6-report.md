# Phase 6 · 常驻非流式 HTTP 推理服务

**开发版本 0.0.7**　[HTTP v1 契约](../contracts/http/v1/README.md) · [真实运行记录](../experiments/phase-6/macos-arm64.json) · [自动化验收](../tests/http_service.py)

在同一个进程中验证加密模型、加载一次、处理多次对话。主程序只使用 SecureModel。测试替身单独编译，正式程序没有切换到模拟回复或原始 GGUF 的参数。服务同时复用了已锁定 llama.cpp 源码中的 cpp-httplib 0.70.0 与 nlohmann/json，不单独下载 HTTP 依赖。

## 可复现用法

已有 Phase 5 本地依赖时，执行以下命令。全新环境先按 [README](../README.md) 准备推理库和真实权重。

```sh
cmake --preset inference -DMODELSHIELD_REAL_TESTS=ON
cmake --build --preset inference --parallel 4
ctest --preset inference -R '^http[.]'
python3 -I examples/serve_local.py
```

最后一条命令会在前台保持运行。用另一个终端发起请求，按 Ctrl+C 停止演示。临时包和独立测试密钥只用于这次启动。发布流程仍应把签名私钥留在发布端。只跑真实场景并得到 JSON 记录可执行以下命令。

```sh
python3 -I tests/http_service.py real build/inference \
  models/qwen2.5-0.5b-instruct-q4_k_m.gguf > build/http-observation.json
```

## 生命周期和取消

- [服务入口](../server/main.cpp) 读取包外策略，绑定回环端口后才加载模型。加载期间 healthz 可用，readyz 返回 503。成功后原子发布 ready，读取 ready 的处理线程可以访问已经构造好的生成器。失败时保持 failed，允许查询状态，修正配置后需重启。
- [HTTP 层](../server/service.cpp) 使用 4 个工作线程，网络任务队列上限 16，每个连接仅处理一个请求，读写超时分别为 5 秒。单独的原子标志控制一个推理槽。已进入处理器的并发对话遇到繁忙直接返回 503，附 Retry-After。不会为推理另起无界队列。网络层饱和时探针也可能受影响。
- [生成层](../inference/engine.cpp) 使用单调时钟的绝对截止时间，传给 llama.cpp CPU 中止回调。断连或停止以调用方的取消谓词在预填和解码批次边界检查。上下文、采样器和批次析构后，处理器才释放推理槽。超时不创建脱离管理的生成线程。
- SIGINT 和 SIGTERM 只在信号处理函数设置原子停止标志，主线程停止监听并等待处理器退出，最后释放模型。模型自身加载不能被此信号立即抢占。超时是协作式预算，不含上传、解析和网络返回时间，不保证硬实时。日志记录请求 ID、序号、结果和用时，不记录请求体、模型输出、密钥或本地路径。

## 验收证据

测试覆盖两类场景。独立 [http_fixture](../server/fixture.cpp) 提供可控的慢请求和异常，便于稳定复现并发行为。真实服务使用签名加密的 Qwen2.5-0.5B-Instruct Q4_K_M，在加载成功后移走测试包和密钥，验证后续请求不依赖重新加载。

| CTest 名称 | 检查内容 |
|---|---|
| http.startup | 加载期间拒绝对话，随后只成功加载一次 |
| http.contract | v1 样例、消息顺序、请求 ID、UTF-8、重复键、输入体积、无效 JSON、异常恢复、日志检查 |
| http.control | 慢请求期间健康检查可用，第二个请求立即得到繁忙，断开与超时后恢复 |
| http.shutdown | 生成中发出 SIGTERM，观察取消日志和进程退出 |
| http.failed | 缺失发布包时进程存活，就绪失败且不生成 |
| http.real | 真实模型 A/B/A、上下文预算、超时、恢复和损坏签名重启 |

本机 macOS arm64 的单次真实演示，监听后约 1835 ms 就绪，成功加载 1 次，共 6 次取得推理槽。以下数字是服务侧占用时间，未统计网络延迟。

| 顺序 | 请求 | HTTP | 用时 ms |
|---|---|---:|---:|
| 1 | 英文 A，达到输出长度上限 | 200 | 145 |
| 2 | 中文 B，自然停止 | 200 | 63 |
| 3 | 同一英文 A，回复和停止原因一致 | 200 | 140 |
| 4 | 消息字符数合法，模板分词后超过上下文 | 422 | <1 |
| 5 | 长输入，10 ms 生成预算 | 504 | 11 |
| 6 | 再次提交 A，结果与首次一致 | 200 | 137 |

第一次编写第 4 个用例时，输入先触发 4096 字符限制，未到达分词器。改用 2400 个 ASCII 字符构造超过 1024 token 的提示后，确认请求在进入推理槽后被拒绝。两个层次都有独立断言。第 1、3、6 次的回答摘要与 [Phase 5 的原始句柄对照](../experiments/phase-5/macos-arm64.json) 一致。另一个进程尝试加载签名损坏的包，始终未就绪，加载成功和推理尝试计数均为零。

macOS 本地的 debug、release、sanitize 各执行 51 项，inference 和 inference-sanitize 各执行 67 项，均通过。内存检查使用 ASan 和 UBSan。Linux 的 CI 在带 `[gguf]` 标记的推送上覆盖真实模型，常规提交仍运行无权重的接口测试。

## 边界和下一阶段

只支持本机回环，未启用 TLS、用户认证、流式响应、内容审核、跨容器网络或并行推理。当前 HTTP 契约为 SecureLLM 后续适配提供样例，未改动网关和 BinaryGuard。演示记录用于说明一次请求序列的行为，不能据此估计并发容量或长期内存趋势。

**Phase 7 · 自动化测试与性能实验** 将建立可重复的端到端验收入口，对照原始、加密加载和常驻 HTTP 路径，区分启动与热请求延迟。按输入长度和并发量采集 P50、P95、吞吐、繁忙拒绝比例、超时后恢复时间、驻留内存和文件描述符趋势，保存环境参数、原始数据和回归判定依据。
