# Phase 1 · 模型文件管理与明文包格式

[快速复现](../README.md) · [格式规范](package-format-v1.md) · [Linux 三种构建记录](https://github.com/Zykis1024/ModelShield-CPP/actions/workflows/ci.yml)

开发版本 0.0.2。测试全部采用合成文件，未下载大模型，未调用任何推理服务。原有 8 项测试保留，新加 1 项 C++ SDK 检查与 12 项命令行场景。通过 CTest 查看每项结果，三种预设运行同一套测试。

## 如何复验

```sh
set -e
for preset in debug release sanitize; do
    cmake --preset "$preset"
    cmake --build --preset "$preset" --parallel 2
    ctest --preset "$preset" --output-on-failure
done
```

只跑本阶段测试可以使用 `ctest --preset debug -R '^package\.'`。本机环境为 macOS ARM64、Apple Clang 21、CMake 4.5.1、Ninja 1.13.2、OpenSSL 4.1.0、Python 3.9.6。Linux 由 GitHub Actions 在 Ubuntu 24.04 验证。

| 场景 | 测试依据 |
|---|---|
| 清单编解码 | 最大字段、最大声明长度、清单每个截断前缀和内嵌 NUL 路径 |
| 二进制往返 | 含零字节、非 ASCII 字节、空格与中文路径。用 Python 独立核对 JSON 和摘要 |
| 分块处理 | 1、65535、65536、65537 和 131072 字节 |
| 路径与元数据 | 空文件、目录、命名管道、符号链接、无效标签和超长标识 |
| 严格清单 | 重复与未知字段、超大整数、错误版本、无效长度和多余尾部 |
| 内容错误 | 截断、追加和等长修改均失败。导出不生成最终文件 |
| 发布失败 | 已有文件与目录不覆盖。写入上限为 1024 字节时，失败后无残留临时目录 |
| 竞争发布 | 两个进程争用同一目标，只有一个成功，最终清单与成功者一致 |
| 保护边界 | 同时修改负载和摘要可以通过一致性检查。Phase 2 另做发布方签名 |

### 额外实验

在本机 Release 模式下按顺序写入字节 0 到 255，循环 262144 次，末尾追加 ASCII 的 `end`。共 67,108,867 字节。Python hashlib 与 CLI 输出的 SHA-256 均为 `00f4c757d12b4d8dc148d72caa37871b3aeaaab4b30d0079f7ed5edc005699ad`。打包、检查、导出清单相同，原文件与导出文件通过 `cmp`。64 GiB 是格式限制，未实测该大小的完整文件。

### 以后复盘

1. 为什么摘要和复制需要使用同一个输入句柄？
2. 为什么先检查目标不存在，发布时仍然需要系统提供的排他重命名？
3. 为什么同时更新负载和清单能通过检查？签名应覆盖哪些字节？公钥应从哪里获得？
