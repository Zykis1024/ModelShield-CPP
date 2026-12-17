# ModelShield-CPP

C++20 模型文件管理工具和 SDK。Phase 1 支持流式读取、创建目录包、检查长度和 SHA-256、导出原文件。**当前格式为明文，未经签名。** 仅用于本地开发和合成数据。

[包格式 v1](docs/package-format-v1.md) · [Phase 1 验收](docs/phase-1-report.md) · [Phase 0 验收](docs/phase-0-report.md) · [开发路线](ROADMAP.md) · [联调约定](docs/integration-plan.md) · [后续学习计划](docs/study-plan.md) · [Linux CI](https://github.com/Zykis1024/ModelShield-CPP/actions/workflows/ci.yml)

## 从源码运行

需要支持 C++20 的 Clang 或 GCC、CMake 3.21 及以上、Ninja 和 OpenSSL 3 或更高版本的开发库。macOS 可用 `brew install cmake ninja openssl`，Ubuntu 24.04 可用 `sudo apt install build-essential cmake ninja-build libssl-dev python3`。测试另需 Python 3.9+ 标准库。项目本身不下载依赖，测试不需要模型、凭据或云端推理。

在仓库根目录执行以下命令。

```sh
cmake --preset debug
cmake --build --preset debug --parallel 2
ctest --preset debug
./build/debug/modelshield-cli version
```

应输出 `ModelShield 0.0.2`。运行 `./build/debug/modelshield-cli --help` 查看帮助。缺少命令、未知命令或多余参数会写入标准错误并返回 2。

| 预设 | 用途 | 目录 |
|---|---|---|
| `debug` | 日常开发 | `build/debug` |
| `release` | 优化构建，验证测试在优化后仍然执行 | `build/release` |
| `sanitize` | 开启 AddressSanitizer 与 UndefinedBehaviorSanitizer | `build/sanitize` |

将上述配置、构建和测试命令里的 `debug` 同时换成对应预设名即可。三个预设各运行相同的 21 条测试。GitHub Actions 对 main 推送和拉取请求执行 Linux 验证。

## 用三个字节试跑

在项目根目录执行。每次创建新目录，避免覆盖之前的结果。

```sh
demo=$(mktemp -d)
cli=./build/debug/modelshield-cli
printf abc > "$demo/input"
"$cli" info "$demo/input"
"$cli" pack-plain "$demo/input" "$demo/demo.mspkg" demo v1
"$cli" inspect "$demo/demo.mspkg"
"$cli" extract-plain "$demo/demo.mspkg" "$demo/output"
cmp "$demo/input" "$demo/output"
```

成功时 `cmp` 无输出。检查结果见 [完整清单示例](docs/package-format-v1.md)。模型源文件和包不要存入版本库。

## 从哪里开始读

- [package.hpp](include/modelshield/package.hpp) 提供公开接口，[manifest.cpp](src/manifest.cpp) 实现 v1 清单编解码，[package.cpp](src/package.cpp) 负责文件读写与发布。
- [packages.py](tests/packages.py) 使用独立的 JSON 与 SHA-256 实现核对 CLI 行为。

- [CMakeLists.txt](CMakeLists.txt) 定义版本、目标和测试，`ModelShield::core` 将 C++20 和公开头文件路径传递给使用方。
- [version.hpp](include/modelshield/version.hpp) 提供首个公开接口，[cli.cpp](apps/cli.cpp) 展示调用方式。
- [file.hpp](src/file.hpp) 在内部管理输入文件的唯一所有权，[core_tests.cpp](tests/core_tests.cpp) 验证移动与提前返回时的关闭行为。
- [cli.cmake](tests/cli.cmake) 逐项检查进程退出码、标准输出和标准错误。

本地权重、模型包、密钥和构建产物应与源码分开存放。仓库中不提交真实凭据、对话和模型文件。当前版本号用于开发验证，尚未发布 SDK。
