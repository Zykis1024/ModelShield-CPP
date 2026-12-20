# ModelShield-CPP · Third-party software / 第三方组件

The project code uses [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0). Upstream components keep their own terms. Review the exact build inputs and notices before redistribution.

| 组件 | 用途与范围 | 核对依据 |
| --- | --- | --- |
| [OpenSSL 3+](https://openssl-library.org/source/license/) | Crypto 库，容器使用 Debian libssl3t64 | Apache-2.0，附发行版版权文件 |
| [libsodium](https://github.com/jedisct1/libsodium) | 流式加密，容器使用 libsodium23 | 主许可 ISC，其他代码见包内版权文件 |
| [llama.cpp](https://github.com/ggml-org/llama.cpp/tree/7b923e60af99239b876f33c192b736623ab573cf) | 可选 CPU 推理，容器构建使用锁定源码 | MIT，保留上游许可证 |
| cpp-httplib、[nlohmann/json](https://json.nlohmann.me/home/license/) | 来自同一份 llama.cpp 源码的 HTTP 和 JSON 组件 | MIT，分别附带声明 |
| zlib 与 Zstandard | Debian zlib1g、libzstd1 运行库 | 随包附带 zlib1g.txt 与 libzstd1.txt 版权和许可声明 |
| Debian 运行库 | 容器复制 libc6、libgcc-s1、libstdc++6 中的文件及加载器 | 以包内版权、LGPL/GPL 和适用的运行库例外为准 |
| [Qwen2.5-0.5B-Instruct-GGUF](https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF/tree/9217f5db79a29953eb74d5343926648285ec7e67) | 按需下载的测试模型，权重不随源码和候选包分发 | inference/lock.json 记录 Apache-2.0、版本与摘要 |

## Delivery review · 交付复核

- 新构建由 deploy/stage.py 收集声明，随 dist/licenses 和镜像 /licenses 交付。项目许可为 ModelShield-CPP.txt，本表为 third-party.txt。artifacts.json 记录软件包版本和运行时摘要。
- 升级依赖时，核对上游版权年份、vendored 文件、NOTICE、镜像实际复制的共享库及其对应源码获取方式。分发镜像或二进制前单独确认所需源码、许可和再分发条件，保留交付证据。
- CMake、Ninja、编译器、Python、jsonschema、Docker 和 CI 检查工具仅用于构建或验证。外部网关与 BinaryGuard 工具各自维护，按独立版本核验。

Keep notices with the exact build. Check corresponding source availability and distribution obligations for each shipped library before publishing binaries or images. Model weights are excluded.
