# Phase 3 · 模型权重加密与解密

[格式与密钥约定](sealed-format-v1.md) · [自动演示](../examples/sealed_demo.py) · [测试](../tests/sealed.py) · [独立分块测试](../tests/sealed_stream_tests.cpp) · [Linux CI](https://github.com/Zykis1024/ModelShield-CPP/actions/workflows/ci.yml)

开发版本 0.0.4。macOS ARM64 使用 Apple Clang 21、OpenSSL 4.1.0、libsodium 1.0.22、CMake 4.5.1 和 Ninja 1.13.2。Debug、Release、Sanitize 各执行同一套 48 项测试，包含 34 项历史检查、12 组加密包场景、1 项独立流测试和 1 项演示。数据和密钥均为临时合成样本。

## 验收观察

| 问题 | 结果 |
|---|---|
| 刚好整块时能否结束？ | 测试 1、65535、65536、65537、131072 和 131073 字节，逐字节恢复。拒绝空输入 |
| 没有私钥能否运行？ | 打包后移除本次演示的私钥，使用公钥和数据密钥验证并成功导出 |
| 同一输入会否产生相同密文？ | 两次打包流头与摘要不同。互换同一发布的不同密文时，最终摘要检查阻止导出 |
| 摘要与签名均有效时，损坏的流能否通过？ | 测试重排、重复块、头部和首尾块损坏。重新计算摘要并用临时私钥签发，块认证仍拒绝 |
| 所有块都可认证，是否足以宣布完成？ | 直接调用 libsodium 构造有效块。缺少 FINAL、提前 FINAL、非预期 PUSH 均返回 invalid_stream |
| 是否能把已加密的权重改标成另一版本？ | 修改版本并用临时私钥重新签发后，块的额外认证数据不匹配，验证拒绝 |
| 失败时是否保留已有数据？ | 拒绝覆盖已有密钥、包和输出文件。限制写入上限以模拟中途失败，检查打包与导出均未发布半成品 |
| 是否先检查发布来源？ | 错公钥或版本不符且数据密钥缺失时，先返回签名或版本错误。明文和签名入口均不能导出加密包 |

## 本地实验

[原始记录](../experiments/phase-3/macos-arm64.json) · [复现脚本](../benchmarks/sealed_io.py)

每组连续运行三轮。每项操作用独立的 Release CLI 进程，耗时取三轮中位数，RSS 取三轮进程峰值中的最大值。耗时包含进程和计时器启动、文件 I/O 及相应密码操作。每轮单独复算密文与恢复文件 SHA-256，六轮均匹配。

| 明文大小 | 密文大小 | 加密打包 ms | 完整验证 ms | 解密导出 ms | 各操作峰值 RSS MiB，依次为打包、验证、导出 |
|---|---:|---:|---:|---:|---|
| 4096 B | 4137 B | 5.77 | 5.52 | 5.42 | 4.56 / 4.52 / 4.55 |
| 64 MiB + 3 B | 67,126,316 B | 218.41 | 206.94 | 218.02 | 4.56 / 4.52 / 4.55 |

两组的单次流处理均使用 65,536 字节明文缓冲和 65,553 字节密文缓冲。缓冲合计 131,089 字节，不包含流头、库状态、stdio 和运行时开销。进程峰值是另一项指标。样本小，未控制文件缓存，不能外推设备吞吐量。64 GiB 上限只检查长度运算，未测试同等大小的真实文件。本阶段没有加载模型或测量推理性能。

## 复现

```sh
set -e
for preset in debug release sanitize; do
    cmake --preset "$preset"
    cmake --build --preset "$preset" --parallel 2
    ctest --preset "$preset" --output-on-failure
done
python3 examples/sealed_demo.py
python3 benchmarks/sealed_io.py
```

仅运行新增测试可用 `ctest --preset debug -R '^sealed\.'`。性能脚本另需 macOS 的 `/usr/bin/time -l` 或 Linux 的 GNU time，输出 JSON 到标准输出。脚本使用临时目录，不保存权重、密钥或对话。

## 复盘与下一阶段

复盘时沿着“签名验证 → 每块认证 → FINAL 与 EOF → 摘要比对 → 发布”画一次失败路径。解释为何第一块通过时不能公布整个文件，以及为什么数据密钥需要单独交付。

**Phase 4 · llama.cpp 接入与原始 GGUF 推理基线**　选择许可明确的小型量化模型，固定模型与推理库版本，先跑原始 GGUF，再封装 C++ 推理调用。验证文件句柄加载、上下文隔离和资源释放，记录加载耗时、首 token 延迟、解码速度及峰值内存。加密包直连推理引擎留给 Phase 5。
