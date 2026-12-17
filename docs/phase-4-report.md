# Phase 4 · llama.cpp 接入与原始 GGUF 推理基线

开发版本 0.0.5。目标是验证真实模型能否从一个由调用方管理的文件句柄加载，并为下一阶段测出可对照的原始推理成本。

**结论**　在 Apple M5 上，模型能从无目录项的临时文件加载。调用方关闭文件后仍能生成文本。同等设置下，路径与句柄加载得到相同的回答摘要。下一阶段优先复用同一个已验证的文件句柄，省去按路径重新打开模型的步骤。当前原始入口仅供本地可信文件实验。

## 可复现输入

- [llama.cpp v1.2.0 的公开头文件](https://github.com/ggml-org/llama.cpp/blob/7b923e60af99239b876f33c192b736623ab573cf/include/llama.h) 与 [simple 示例](https://github.com/ggml-org/llama.cpp/blob/7b923e60af99239b876f33c192b736623ab573cf/examples/simple/simple.cpp) 取自相同的 MIT 许可源码包。命令行 JSON 序列化使用该归档随附的 nlohmann/json。
- [Qwen2.5-0.5B-Instruct-GGUF](https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF/tree/9217f5db79a29953eb74d5343926648285ec7e67) 选 Q4_K_M，491,400,032 字节，Apache-2.0。两个下载的修订、大小和 SHA-256 见 [lock.json](../inference/lock.json)。仓库不含源码归档和权重。校验只能证明输入与清单一致，使用者仍需信任清单来源。
- macOS 27.2.1 arm64，Apple M5，24 GiB，Apple Clang 21，CMake 4.5.1，Release。CPU 后端，保留 Apple Accelerate，关闭 Metal、CUDA、OpenMP、原生架构自动优化、mmap 和延迟加载。CPU 线程数指引擎设置。上游示例只做独立冒烟测试，沿用其默认文件加载策略，未纳入测量。

在仓库根目录执行以下命令。首次下载需要联网，使用已有输入可将准备命令加上 `--check`。真实测试会临时复制一份公开权重，需额外约 492 MB 可写临时空间。

```sh
python3 -I tools/prepare_inference.py --model
cmake --preset inference -DMODELSHIELD_REAL_TESTS=ON
cmake --build --preset inference --parallel 4
cmake --build --preset inference --target upstream-simple
model=models/qwen2.5-0.5b-instruct-q4_k_m.gguf
build/inference/upstream-simple -m "$model" -ngl 0 -n 12 "The capital of France is"
build/inference/modelshield-infer "$model" --loader handle --threads 4 --ctx 1024 \
  --max-tokens 16 --prompt 'Write one paragraph about how rain forms.'
ctest --preset inference
python3 -I benchmarks/raw_inference.py > build/raw-inference.json
```

## 从句柄到回答

[RawModel](../include/modelshield/inference.hpp) 在构造时加载模型，调用者持有可定位的二进制流，初始偏移必须为零。构造后偏移未定义，调用者可立即关闭。模型、上下文、批次及采样器分别用 RAII 管理。串行使用同一模型，每次调用都新建上下文和采样器，检查序列 0 的初始 KV 最大位置为 −1。

[生成过程](../inference/engine.cpp) 依次应用模型聊天模板，分词，检查提示词与最大输出之和，按最多 512 个 token 分批预填，再以贪心策略逐个采样。拒绝超预算输入，不自动截断。结束标记不计入输出。多轮历史由调用方显式提供。限制为含聊天模板的单文件纯解码模型，本次仅验证锁定的 Qwen。CLI 将截断引起的无效 UTF-8 替换为 U+FFFD。

| 测试 | 可观察的结果 |
|---|---|
| inference.invalid | 错误选项、缺失文件、目录、非 GGUF 数据返回明确错误 |
| inference.integrity | 源码包与权重先校验，失败时跳过依赖它的真实推理测试 |
| inference.sdk | 拒绝空流及非零偏移。检查加载成功后调用方仍持有流，并在关闭后推理。对无目录项的临时文件重复验证。预热后两次销毁模型均未增加描述符数。无效消息和超预算请求后仍能生成 |
| inference.isolation | 两种入口分别执行英文 A、中文 B、英文 A，检查初始 KV 位置、回答一致性、输出上限与自然停止 |
| inference.context | 带 system 与历史的输入超过单批容量，重复生成一致。128 token 上下文拒绝过长输入 |

## 内存检查与跨平台复验

在 macOS 上，仅给适配器启用 ASan 和 UBSan、同时链接普通版 llama.cpp 时，词表加载阶段出现越界读报告。混合构建可能让共享模板实例使用不一致的 libc++ 容器标注。现在整个推理目录（包括 llama.cpp 和 ggml）统一启用检查，保留 Release 优化，使用单独的构建目录，以免污染性能基线。未关闭容器检测，也未添加错误豁免。在相同的 -O3 优化下，普通推理构建和统一检查构建各通过 53 项测试，原报告未再出现。

```sh
cmake --preset inference-sanitize
cmake --build --preset inference-sanitize --parallel 4
ctest --preset inference-sanitize
```

此预设需要已准备好的权重。默认的 `sanitize` 预设仍仅运行 48 项核心测试。[Linux 验收记录](https://github.com/Zykis1024/ModelShield-CPP/actions/runs/50051137852) 包含三组核心测试和独立 CPU 构建下的真实模型测试。Linux 的推理作业使用普通优化构建，不复用 macOS 的性能数据。

## 实测结果

[基准脚本](../benchmarks/raw_inference.py) 按正序和逆序交替运行四组配置，共五轮。每组每轮启动一个新进程，加载一次，预热两次，正式测量六次。共 20 次加载、40 次预热、120 次正式请求。固定英文提示经聊天模板处理后为 16 个输入 token，每次生成 16 个 token。四组回答的 SHA-256 一致。[逐次记录与统计](../experiments/phase-4/macos-arm64.json) 中的 samples 列顺序见 fields。

| 入口 | 线程 | 上下文 | 加载 ms | 首 token ms 中位 / P95 | 解码 token/s | 请求总耗时 ms | 峰值 RSS MiB |
|---|---:|---:|---:|---:|---:|---:|---:|
| 路径 | 4 | 1024 | 225.53 | 45.11 / 45.67 | 166.30 | 135.73 | 543.70 |
| 句柄 | 4 | 1024 | 224.29 | 45.25 / 45.78 | 165.30 | 136.38 | 541.97 |
| 句柄 | 1 | 1024 | 223.64 | 130.00 / 132.11 | 89.42 | 298.20 | 543.91 |
| 句柄 | 4 | 4096 | 206.43 | 47.14 / 48.44 | 165.55 | 138.35 | 579.94 |

除标明的 P95 和 RSS 最大值外，表中均为中位数。加载使用每组五个样本，系统文件缓存未清空。其余延迟和吞吐量使用每组三十个正式样本，P95 取排序后第 29 项。RSS 来自 getrusage 的进程历史高水位，包含引擎与分配器。

- 首 token 从 generate 入口计到首次采样，含模板、分词、上下文创建和预填。模型加载、输出序列化及网络时间不在其中。CLI 整段输出，用户实际看到回答还需等待后续生成。
- 解码速度为首个到最后一个有效 token 间的生成间隔数除以秒数。少于两个输出 token 时报告 null。请求总耗时包括终止判断、反分词和请求资源释放。
- 同配置下两种入口首 token 中位数相差 0.14 ms，无法据此判断谁更快。将句柄组从 1 线程改成 4 线程后，解码吞吐约为原来的 1.85 倍。固定短输入，将上下文容量提高至 4096 后，峰值 RSS 增加约 38 MiB。上下文在加载后才分配，不能把加载波动归因于容量变化。
- 本次只能说明这台机器、该模型和短提示下的表现。未测 GPU、并发、长输入吞吐或真实冷盘启动。描述符计数和初始 KV 检查也无法证明内存已擦除或系统级隔离。

## 下一阶段 · Phase 5 安全模型加载 SDK

将 Phase 3 的验签和分块认证解密连接到这里的句柄接口。限定明文临时文件的权限和生命周期，校验末块、文件结束与摘要后再回卷并交给引擎。引擎入口增加可测试的调用计数，错误公钥、错钥、篡改或截断时应为零。对已通过认证但无法解析的 GGUF 单独验证加载失败和资源清理。用同一模型与提示比较回答摘要、额外启动延迟和峰值内存。原始路径保留为实验对照，不向未来的网关提供原始文件入口。
