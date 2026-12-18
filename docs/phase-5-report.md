# Phase 5 · 安全模型加载 SDK

**开发版本 0.0.6**　同一份 Qwen2.5-0.5B-Instruct Q4_K_M 权重经过加密打包、签名和验证后，生成的回答与原始句柄路径一致。六轮配对中，额外启动延迟的中位数为 1.638 秒。主要成本发生在初始化，后续请求复用已加载的模型。

## 接入

按 [README](../README.md) 准备锁定依赖，启用 `MODELSHIELD_INFERENCE`。在同一 CMake 构建树内使用 `target_link_libraries(my_app PRIVATE ModelShield::secure)`。下面的函数接收由部署方提供的路径和策略，返回可在进程中长期持有的对象。

```cpp
#include <modelshield/secure_model.hpp>

modelshield::SecureModel load(const std::filesystem::path& package,
                              const modelshield::LoadPolicy& policy,
                              modelshield::LoadReport& report) {
    return modelshield::SecureModel(package, policy, &report);
}

// 调用示例，路径、版本与允许的大小均来自包外配置。
void example() {
    modelshield::LoadPolicy policy{
        "keys/publisher.pub.pem", "keys/release.key", "runtime-private",
        {"demo", "v1"}, 1024ULL * 1024 * 1024
    };
    modelshield::LoadReport report;
    auto model = load("release.mspkg", policy, report);
    auto reply = model.generate({{"user", "What is 2 + 2?"}}, {1024, 16, 4});
}
```

- [LoadPolicy](../include/modelshield/load_policy.hpp) 要求公钥、独立的数据密钥、私有目录、模型 ID 和版本。可选的 `payload_sha256` 固定密文包的载荷摘要。重新打包会随机化加密流，即使模型相同也要更新摘要。请从可信发布记录取值。默认明文上限 1 GiB，不能高于核心库上限。它不能限制推理引擎本身的内存占用。
- [SecureModel](../include/modelshield/secure_model.hpp) 仅接收加密包。每次构造重置调用方提供的报告。捕获 `PackageError` 处理包和文件错误，捕获 `InferenceError` 处理引擎错误。构造抛出异常时不会返回半初始化模型。报告只用于观测，不能代替授权或作为下次加载的凭据。
- 成功后可读取 `release()` 的签名元数据。串行调用 `generate()`，每次新建上下文。对象不保存密钥路径或原始流，不支持复制。不应将原始文件模式或部署配置开放给 HTTP 请求。

## 从包到引擎

1. [包读取器](../src/package.cpp) 打开包目录，使用外部公钥对原始清单验签，再解析和校验模型及版本。核对密文长度与密钥文件，检查明文上限和可选的摘要固定值。未经确认的清单不能决定临时文件大小。
2. [临时文件](../src/verified_input.cpp) 通过当前用户的 0700 目录描述符创建。使用随机文件名、独占创建、0600 权限和关闭执行继承标志，立即用同一目录描述符取消目录项，核对所有者、权限和链接数。此后才允许写入。创建与取消目录项之间若中断，可能留下空文件。部署方应控制目录及其父路径。
3. [流式解密](../src/sealed_stream.cpp) 每次认证至多 64 KiB 明文，逐块写入。密文 SHA-256 在同一遍读取中累计。末块标记、EOF、最终摘要、输出刷新、实际长度和回卷全部成功，才会构造内部 `VerifiedInput`。中途失败时，即使前面已有认证通过的块，整个临时流也会被关闭。
4. [SDK](../inference/secure_model.cpp) 在调用 `RawModel(FILE*)` 前递增 `engine_calls`，统计的是适配器入口调用次数。模型在关闭 mmap 和延迟加载的配置下从同一流加载，成功关闭句柄后设置 `ready`。无按文件名重开明文的步骤。SDK 不尝试从失败的包回退至原始权重。

临时文件仍可能占用磁盘空间。取消目录项会移除文件名，打开的描述符仍然可以读取文件，参见 [unlink(2)](https://man7.org/linux/man-pages/man2/unlink.2.html)。本阶段信任主机、同用户进程、发布者以及部署配置。签名证明来源，不能保证 GGUF 解析器对任意输入安全。没有承诺物理擦除、纯内存解密、进程内明文保密、防回滚状态存储或硬件隔离。

## 可复验的失败路径

| 场景 | 预期与实测 |
|---|---|
| 其他公钥、错误签名、错误数据密钥 | SDK 引擎调用 0，未就绪 |
| 首块、中间块、末块被改动，密文截断 | SDK 引擎调用 0，未就绪 |
| 同密钥、同版本和同长度的另一份有效密文，保留原签名清单 | 各块认证通过，最终摘要拒绝，调用 0 |
| 限制进程写入大小，模拟临时文件写入失败 | 调用 0，临时目录为空 |
| 已签名且解密成功的普通字节文件 | 调用 1，模型加载失败，未就绪 |
| 版本、明文上限、固定摘要或临时目录权限不符 | 在内部交接前拒绝 |
| 验证后移走原包、覆盖路径 | 从原句柄读取的内容仍逐字节匹配 |
| 子进程持有已验证文件后直接执行 `_exit` | 跳过析构后私有目录仍为空，仅验证该中断点 |
| 真实加密 Qwen | 一次引擎加载，多次独立请求，输出摘要与原始对照一致 |

[句柄与策略测试](../tests/verified.cpp) 不需要模型。使用 [SDK 探针](../tests/secure_sdk.cpp) 和 [合成测试](../tests/secure.py) 在每个失败场景连续运行三次，检查计数、未就绪、描述符及残留。CLI 对缺失策略、混用加载模式、重复选项及无效模型拒绝输出 ready。原始模式另保留作实验对照。

## 性能及资源

[原始记录](../experiments/phase-5/macos-arm64.json) · [测量脚本](../benchmarks/secure_inference.py) · [固定依赖](../inference/lock.json)

Apple M5，macOS arm64，CPU Release，4 线程，上下文 1024，贪心采样。原始权重 491,400,032 字节，密文载荷 491,527,539 字节。每轮两条路径各启一个进程，交替先后顺序。每个进程加载一次，预热一次，正式测量五次。共六轮、十二次加载、六十次正式请求。固定英文提示经过模板处理后为 16 个 token，输出 16 个 token，所有回答摘要一致。没有清空系统文件缓存，打包时间不计入启动。

| 指标 | 原始句柄 | 加密包 |
|---|---:|---:|
| 加载中位数 | 220.945 ms | 1860.438 ms |
| 加载后首 token 中位数 | 45.316 ms | 44.904 ms |
| 解码速度中位数 | 163.79 token/s | 163.29 token/s |
| 请求耗时中位数 | 137.203 ms | 138.139 ms |
| 进程峰值 RSS 最大值 | 542.328 MiB | 547.094 MiB |

逐轮相减再取中位数，额外启动时间为 1638.133 ms。加密路径的验证、解密和临时文件准备合计中位数 1661.851 ms，引擎构造中位数 195.538 ms。各列分别统计，不能把中位数直接相加。首 token 不含模型启动和对外发送。此样本仅能说明固定短输入和本机 CPU 的表现。

另起一个进程连续八次构造、推理和销毁。每次销毁后描述符计数均为 5（含计数操作自身打开的目录）。当前驻留内存由 58.67 MiB 增至 72.73 MiB，第 3 至第 8 次增加 0.25 MiB。记录区分了当前驻留值和进程峰值。短期结果不能证明长期内存稳定。

## 复现与下一阶段

在仓库根目录运行以下命令。完整实验使用临时密钥，打包后删除签名私钥。脚本结束时清理测试包和密钥，不输出密钥内容。

```sh
python3 -I tools/prepare_inference.py --model
cmake --preset inference -DMODELSHIELD_REAL_TESTS=ON
cmake --build --preset inference --parallel 4
ctest --preset inference
python3 -I benchmarks/secure_inference.py > build/secure-measurements.json
cmake --preset inference-sanitize
cmake --build --preset inference-sanitize --parallel 4
ctest --preset inference-sanitize
```

**Phase 6 · 常驻非流式 HTTP 推理服务** 将在服务启动时构造一次 SecureModel，区分存活与就绪，限制请求体和 token，设置单推理槽与繁忙拒绝，并让取消和超时传递到生成循环。验证加载失败不接收推理，连续两轮请求没有上下文残留。为 SecureLLM-Infra-Lab 预留稳定响应和错误格式。
