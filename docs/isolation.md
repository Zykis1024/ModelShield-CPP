# 推理进程隔离 · Runtime isolation

[Linux implementation](../server/isolation.hpp) · [Compose](../deploy/compose.yaml) · [Policy](../contracts/isolation.json) · [Evidence checks](../tools/runtime_policy.py)

Release builds require the supplied Docker Compose envelope on native Linux AMD64 or ARM64, with a private PID namespace and cgroup v2. The server checks effective kernel settings before binding. Two synchronized seccomp filters restrict model loading and subsequent request handling. Readiness follows the second filter, including on a rejected load. Development presets, the publisher CLI and separate health probes do not run under the server filters.

## 部署要求

沿用[容器交付说明](commands.zh-CN.md)，使用随包 Compose、非零 UID 和 GID、Docker 默认 seccomp 和独立容器进程空间。服务必须作为 PID 1 运行。资源档案固定，偏离时退出 78，查看日志中的固定原因码。只有验证隔离环境后才会接触模型材料。

| 检查对象 | 生效要求 |
| --- | --- |
| 身份与权限 | 非 root，五组 capabilities 全空，no-new-privileges，宿主 seccomp 已启用 |
| 文件系统 | 根目录和模型包、公钥、数据密钥挂载只读。临时明文通过立即取消目录项的文件句柄传递 |
| 暂存目录 | 544 MiB tmpfs，0700，属主与服务相同，noexec、nosuid、nodev |
| [cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html) | cpu.max 为 200000 / 100000，内存 2 GiB，交换上限 0，最多 128 个任务 |
| 进程限制 | 256 个文件描述符，core 软硬限制均为零，[dumpable](https://man7.org/linux/man-pages/man2/PR_SET_DUMPABLE.2const.html) 关闭 |
| 网络 | 服务只加入内部网络，无宿主端口。只有网关发布本机端口 |

发布版核心库将原始数据密钥放入独立匿名映射，先标记 MADV_DONTDUMP 并锁页，再读取或生成密钥。无法锁页时终止操作。析构时清零、解锁、解除映射。容器和 CLI 至少需要一页可锁内存。该承诺只覆盖原始数据密钥的工作缓冲区，模型权重、库内状态和外部密钥文件不在此保证范围内。

## 进程内边界

1. 绑定监听端口后、创建监听线程及读取模型前，在 Docker 默认过滤器上叠加[系统调用白名单](https://man7.org/linux/man-pages/man2/seccomp.2.html)。检查 ABI，默认返回 EPERM。只允许匹配固定 glibc 线程标志的 clone。clone3 返回 ENOSYS。限制可执行内存映射，不提供启动其他程序、创建新网络套接字或发起外连的调用。
2. 在加载成功或失败后，使用 TSYNC 把更窄的白名单同步到现有线程。禁止重新打开文件、删除目录项和再次安装过滤器。服务继续通过现有监听端口接收请求。每次安装都用无连接 socket 请求和零长度执行权限请求核验拒绝结果，第二次额外检查打开根目录被拒绝。检查点记录固定字段，不输出地址、请求正文或密钥。切换失败直接退出。
3. 系统调用过滤不检查路径内容。加载时的文件访问仍依赖挂载布局和文件权限。过滤器不能撤销已经打开的描述符，也不防御掌握宿主或 Docker 管理权限的操作者。当前只支持单次加载。变更模型需重启服务。开发版的逐请求 /proc 采样不适用于封闭后的服务。

## 持续验证与处置

[监控器](../server/runtime_watch.hpp)在首次安装过滤器前固定七个只读描述符。封闭后先验证一次，再由主循环每约 250 毫秒使用 pread 读取。四项 cgroup 限额与启动要求完全一致。同时检查主线程的五组 capabilities、NoNewPrivs、Seccomp 和至少三层过滤器。计数只反映层数，过滤器内容依赖安装时的验证。内存或任务数达到上限的 90% 并连续出现三次才判定压力。读失败、字段缺失或策略不符立即隔离。请求与采样双方使用单调时钟检查 2 秒过期，迟到的健康样本无法清除故障。

| 内部信号 | 正常 | 隔离后 |
| --- | --- | --- |
| GET /runtimez | starting 或 verified，固定原因码和检查次数 | quarantined，锁定首个原因与计数 |
| GET /readyz | 模型加载并验证成功后 200 | 503，停止接收新推理 |
| GET /healthz | 200 | 200，保留诊断窗口 |
| POST /v1/chat/completions | 按原协议处理 | 503 runtime_untrusted，执行中的请求在取消检查点中止，返回前再次检查 |

runtime_watch 只记录初次通过和首次隔离。隔离状态和模型加载结果独立，坏签名仍返回 model_not_ready。发生告警后摘除副本，保存事件并确认真实资源配置，正常发送 SIGTERM 后以已验证制品重建。复核计数增长和就绪状态再接流量。无在线解锁接口。仅发布版提供内部探针。单次采样之间的短暂变化可能漏检，监控无法检测主机篡改、所有挂载变化或任意代码替换。

[网关与可选告警面板](https://github.com/Zykis1024/SecureLLM-Infra-Lab/blob/561780d3f846635a203db8f08a9992bf515ff534/docs/modelshield.md)从内部探针提取有限状态。断连会产生监控告警。服务自身不依赖指标抓取决定放行。

## 验收与重放

联合驱动只改变本次创建的测试容器。配额由 2 核收紧为 1 核再恢复，要求直连和经网关均拒绝，计数停止、审计无重复，再停掉模型检查指标与 Mock 路由。原始证据在 evidence/joint.json 中，isolation.json 的 watch 保存重放结果。压力、采样中断、解析错误和并发过期使用[合成样本](../tests/runtime_watch.cpp)，可离线复测。

```sh
c++ -std=c++20 -pthread tests/runtime_watch.cpp -o build/runtime-watch
build/runtime-watch
python3 -I tests/isolation.py
```


[容器测试](../tests/container.py)检查 Docker 的实际设置。缩减 CPU、任务数、描述符配额各触发一次启动拒绝。禁用密钥锁页时发布 CLI 拒绝生成密钥且不留下文件。正常推理和三种加载失败均记录两个检查点。[联合验收](../integration/modelshield/run.py)对网关的正常与坏签名场景重复检查。早期网关实验的驱动快照保存在[历史目录](../experiments/phase-9/run.py.txt)，便于核对当时记录的哈希。

v11 签名索引绑定策略摘要与各架构的 `isolation.json`。按[离线指南](supply-chain.md)验签，验证器从原始 acceptance 和 joint 记录重算隔离报告。测试命令为 `python3 -I tests/isolation.py`。离线验证检查受信构建任务记录的证据，无法证明此刻某台生产主机仍按同一策略运行。

## ARM64 对照实验

[原始记录](../experiments/isolation/arm64.json) · [实验脚本](../benchmarks/isolation.py)

使用已验签的 Phase 12 服务和本阶段首个加固提交 adfd076，在同一台本机 Docker Desktop 上共享相同的加固版 Compose 限额、密封模型、两线程、四个输出 token。按 ABBABAAB 顺序启动，每次预热两次、串行计时十次。就绪时间从容器 StartedAt 算至 Docker 记录 ready 日志的时刻。两组响应摘要全部一致。

| 指标 | Phase 12 | 加固版 |
| --- | ---: | ---: |
| 启动至就绪中位数，4 次 | 2000.8 ms | 1983.0 ms |
| HTTP p50，40 次 | 150.2 ms | 152.3 ms |
| HTTP p95，40 次 | 156.0 ms | 157.4 ms |
| 串行请求数 / 秒 | 6.606 | 6.553 |

仅为单机短测，不能推断其他架构、长文本、并发吞吐或显著性。复测前从可信来源独立验签旧制品并加载对应架构的镜像，在当前干净源码树本地完成 `tools/release.py --smoke`，保留本地 builder 和模型。运行 `python3 -I benchmarks/isolation.py /path/to/verified/dist dist build/comparison.json`。脚本使用本地已有镜像，检查配置摘要，不下载或发布制品。
