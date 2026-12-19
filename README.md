# ModelShield-CPP

C++20 模型文件保护 SDK、命令行工具与本地 HTTP 服务。Phase 3 使用 libsodium secretstream 分块加密权重，用 Ed25519 签名绑定发布信息和密文 SHA-256。运行端通过可信公钥和独立的数据密钥完成验证与解密。模型名称、版本和长度仍可见。

[Apache-2.0](LICENSE) · [第三方组件](THIRD_PARTY.md) · [贡献指南](CONTRIBUTING.md) · [安全反馈](SECURITY.md) · [公开前审查](docs/release/privacy.md)

已锁定 [BinaryGuard 0.5.0](https://github.com/Zykis1024/BinaryGuard/releases/tag/v0.5.0)。原始 0.0.9 候选包保持不变，审计结论由独立收据提供。两个目标均接受了静态审计。ARM64 另用原始服务与网关镜像重跑了 60 对请求。详见[三仓复验](https://github.com/Zykis1024/BinaryGuard/blob/main/docs/phase-5-report.md)。Phase 10 文档与夹具保留当时尚未锁定工具的历史状态。

[综合验收与复现](docs/phase-10-report.md) · [BinaryGuard 契约](contracts/binaryguard/v1/README.md) · [交付门禁](tools/release_gate.py) · [脱敏观测](experiments/phase-10/joint.json)

Phase 9 通过独立的 SecureLLM 网关接入本地模型。测试覆盖认证、脱敏、拒绝、断连取消、错误模型包和跨服务请求关联，保留 60 组直连与网关对照。服务二进制沿用已验证的 0.0.9 候选版。

[网关联调报告](docs/phase-9-report.md) · [真实验收入口](integration/modelshield/run.py) · [离线复算](integration/modelshield/report.py) · [配对数据](experiments/phase-9/observations.json)

Phase 8 提供 Linux 容器和 0.0.9 开发候选包。按提交构建最终 ELF，导出镜像，核对镜像内文件与交付清单，再通过隔离网络执行真实模型验收。

[候选版说明与部署步骤](docs/phase-8-report.md) · [Dockerfile](Dockerfile) · [内部网络 Compose](deploy/compose.yaml) · [交付脚本](tools/release.py)

Phase 7 为原始句柄、加密包和常驻 HTTP 服务提供一键验收。包含启动与生成分段计时、同步并发、超时与断连恢复、连续请求资源采样和离线回放。服务在 CPU 计算过程中也能响应客户端断连。

[实验报告](docs/phase-7-report.md) · [性能图表](experiments/phase-7/dashboard.svg) · [原始数据](experiments/phase-7/observations.jsonl) · [一键验收脚本](benchmarks/acceptance.py)

Phase 6 的 `modelshield-server` 在启动时加载一次加密模型，通过本机 HTTP 提供独立的非流式对话。支持存活与就绪探针、单推理槽、生成超时、断连取消和停机清理。

[HTTP v1 接口](contracts/http/v1/README.md) · [服务端实现](server/service.cpp) · [Phase 6 验收](docs/phase-6-report.md) · [真实请求记录](experiments/phase-6/macos-arm64.json)

Phase 5 的 `ModelShield::secure` 将加密包与 llama.cpp CPU 推理接通。在模型加载前验证发布方、指定版本、密文摘要以及每一个加密块。通过验证的文件句柄只借给引擎一次，首个请求开始前就会关闭。

[安全加载 SDK](include/modelshield/secure_model.hpp) · [策略配置](include/modelshield/load_policy.hpp) · [Phase 5 验收与接入示例](docs/phase-5-report.md) · [配对实验数据](experiments/phase-5/macos-arm64.json)

[Phase 4 验收与性能对照](docs/phase-4-report.md) · [原始样本](experiments/phase-4/macos-arm64.json) · [依赖与权重清单](inference/lock.json)

[加密包规范](docs/sealed-format-v1.md) · [Phase 3 验收](docs/phase-3-report.md) · [性能记录](experiments/phase-3/macos-arm64.json)

[签名包规范](docs/signed-format-v1.md) · [Phase 2 验收](docs/phase-2-report.md) · [包格式 v1](docs/package-format-v1.md) · [Phase 1 验收](docs/phase-1-report.md) · [Phase 0 验收](docs/phase-0-report.md) · [开发路线](ROADMAP.md) · [联调约定](docs/integration-plan.md) · [后续学习计划](docs/study-plan.md) · [Linux CI](https://github.com/Zykis1024/ModelShield-CPP/actions/workflows/ci.yml)

## 从源码运行

需要支持 C++20 的 Clang 或 GCC、CMake 3.21 及以上、Ninja、libsodium 1.0.14+ 与 OpenSSL 3+ 的开发库。macOS 可用 `brew install cmake ninja openssl libsodium`，Ubuntu 24.04 可用 `sudo apt install build-essential cmake ninja-build libssl-dev libsodium-dev openssl python3`。测试另需 Python 3.9+ 标准库和 OpenSSL 3+ 命令行工具。默认的三个核心预设无需下载模型或推理库。

在仓库根目录执行以下命令。

```sh
cmake --preset debug
cmake --build --preset debug --parallel 2
ctest --preset debug
./build/debug/modelshield-cli version
```

应输出 `ModelShield 0.0.9`。运行 `./build/debug/modelshield-cli --help` 查看帮助。缺少命令、未知命令或多余参数会写入标准错误并返回 2。

| 预设 | 用途 | 目录 |
|---|---|---|
| `debug` | 日常开发 | `build/debug` |
| `release` | 优化构建，验证测试在优化后仍然执行 | `build/release` |
| `sanitize` | 开启 AddressSanitizer 与 UndefinedBehaviorSanitizer | `build/sanitize` |

将上述配置、构建和测试命令里的 `debug` 同时换成对应预设名即可。三个预设各运行相同的 52 条测试。GitHub Actions 对 main 推送和拉取请求执行 Linux 验证。

## 构建推理库并验证原始 GGUF

下面的路径与句柄模式用于可信单文件 GGUF 实验，原始权重不经过加密包验证。准备脚本使用 curl 下载锁定的 llama.cpp 源码与公开 Qwen 权重，合计约 533 MB。文件留在本地，已有文件会重新校验，摘要不匹配时停止。构建和生成均可离线进行。

```sh
python3 -I tools/prepare_inference.py --model
cmake --preset inference -DMODELSHIELD_REAL_TESTS=ON
cmake --build --preset inference --parallel 4
ctest --preset inference
./build/inference/modelshield-infer models/qwen2.5-0.5b-instruct-q4_k_m.gguf \
  --loader handle --prompt '请只回答一个数字，二加二等于几？' --max-tokens 16
```

输出为 JSON Lines。第一行记录加载信息，随后每个请求一行，回答在 `text` 字段中。默认路径加载，`--loader handle` 在生成前关闭输入文件。重复 `--prompt` 会发起独立请求，`--system` 和 `--turn 用户消息 助手消息` 可传入共享前缀。命令行参数和生成内容可能被终端记录，请使用公开示例。

需要对推理库和适配器一起做内存检查时，使用 [inference-sanitize 预设](docs/phase-4-report.md#内存检查与跨平台复验)。

不下载权重时省略 `--model`，并在配置时传入 `-DMODELSHIELD_REAL_TESTS=OFF`。这样仍会编译推理入口并测试无效输入。Linux CI 在常规推送和拉取请求时检查推理构建与错误分支。手动运行工作流或推送含 `[gguf]` 标记的 main 提交会追加真实模型验证。

## 构建 Linux 开发候选包

在干净的 Git 检出目录中，以能使用 Docker 和 Compose 的非 root 用户运行。构建工具链使用 Debian 镜像，首次运行需要网络。准备好依赖后，编译阶段断网执行。

```sh
python3 -I tools/prepare_inference.py --model
python3 -I tools/release.py --smoke
python3 -I tools/release.py --verify dist
```

输出目录必须是新路径。已有 dist 时可用 `--output build/rc-next` 指定下一次输出，复核时传入同一路径。只运行 `--verify` 无需 Docker 或权重。推送含 `[container]` 标记的 main 提交或手动运行 CI 可生成私有 Linux amd64 候选包。完整部署参数、资源限制和回滚办法见[阶段报告](docs/phase-8-report.md)。

## 一键验收与性能回归

在已准备权重和依赖的仓库根目录运行以下命令。脚本会离线校验输入、配置并构建 Release、执行 CTest，再用临时密钥打包并验证三条路径。所有服务仅监听本机回环端口，测试结束时退出。

```sh
python3 -I benchmarks/acceptance.py
```

完整实验包括 1,200 次连续请求，输出在 `build/acceptance/` 下的独立目录。每次保留 JSONL 逐次记录、JSON 汇总、SVG 图表和判定结果。可用 `--smoke` 快速验证功能。若只想查看已有结果，可执行下面的命令，无需模型、编译器或网络。

```sh
python3 -I benchmarks/acceptance.py --replay experiments/phase-7/observations.jsonl
```

在同一台机器上另跑完整实验时，可加 `--baseline experiments/phase-7/summary.json`。请使用与本机匹配的基线。工作量、CPU、内核、编译配置或依赖不一致时拒绝比较。详见[采样口径和回归阈值](docs/phase-7-report.md)。

## 启动本机常驻服务

完成上面的真实模型构建后，在第一个终端运行以下命令。脚本离线校验已下载文件，使用临时密钥和临时包启动服务。看到 `"status":"ready"` 后即可发送请求。按 Ctrl+C 停止并清理临时目录。

```sh
python3 -I examples/serve_local.py
```

在第二个终端进入仓库根目录，运行以下命令。

```sh
curl -sS http://127.0.0.1:8080/readyz
curl -sS http://127.0.0.1:8080/v1/chat/completions \
  -H 'Content-Type: application/json' -H 'X-Request-ID: example-001' \
  --data-binary @contracts/http/v1/request.json
```

端口已占用时可用 `--port 0`，按首行日志中的端口更新请求地址。已有加密包的启动命令见 [HTTP v1](contracts/http/v1/README.md)。只支持可信单机演示，服务未提供用户认证、TLS 或内容审核。

## 通过安全加载 SDK 推理

完成上面的真实模型构建后，运行以下命令。脚本使用临时签名密钥和数据密钥打包本地 Qwen，在删除签名私钥后对比原始与受保护路径的回答摘要，再检查同一进程反复加载和销毁后的文件描述符与驻留内存。请为密文包和临时明文预留约 1 GiB 额外空间。

```sh
python3 -I benchmarks/secure_inference.py --smoke
```

已有加密包时可直接使用以下参数。请将路径与预期版本替换成部署配置，使用当前用户所有、权限为 0700 的独立临时目录。临时文件在写入明文前取消目录项，文件系统仍可能把数据写到磁盘。

```sh
build/inference/modelshield-infer release.mspkg --loader sealed \
  --public-key keys/publisher.pub.pem --data-key keys/release.key \
  --model-id demo --model-version v1 --scratch runtime-private \
  --max-mib 1024 --prompt '请只回答一个数字，二加二等于几？'
```

默认明文上限为 1 GiB。可用 `--payload-sha256` 额外绑定由可信发布配置提供的密文摘要。受保护模式校验失败会返回非零退出码，无原始模型回退。只有加载成功且临时句柄已关闭时才会输出 `ready`。

## 运行加密包演示

```sh
python3 examples/sealed_demo.py
```

一次演示会在临时目录生成两类密钥，用 131,075 字节合成文件打包，移除临时签名私钥，验证并导出。它还会检查错误数据密钥和最后一块损坏都无法发布输出。结束时自动清理演示目录。

| 命令 | 作用 |
|---|---|
| `data-keygen NEW_KEY_FILE` | 生成独立的 32 字节数据密钥。保存到仓库外的受限目录，建议使用 .key 后缀 |
| `pack-sealed FILE PACKAGE MODEL_ID MODEL_VERSION PRIVATE_PEM DATA_KEY` | 生成带签名的加密包 |
| `verify-sealed PACKAGE TRUSTED_PUBLIC_PEM DATA_KEY [MODEL_ID MODEL_VERSION]` | 先验签再完整验证密文，不导出明文 |
| `extract-sealed PACKAGE OUTPUT TRUSTED_PUBLIC_PEM DATA_KEY [MODEL_ID MODEL_VERSION]` | 全部验证通过后发布明文输出，不覆盖已有目标 |

签名密钥由原有 `keygen` 生成。部署时建议同时指定预期模型 ID 和版本。数据密钥独立于签名密钥，必须在包外安全交付。开发密钥文件未加密。导出涉及明文暂存，详见[密钥分工和限制](docs/sealed-format-v1.md)。[SDK 接口](include/modelshield/sealed.hpp) · [实现](src/sealed_stream.cpp) · [性能实验](benchmarks/sealed_io.py)

## 运行签名包演示（权重未加密）

```sh
python3 examples/signed_demo.py
```

脚本自动创建并清理临时测试密钥。对比相同权重和摘要被一起修改后，明文包与签名包分别如何处理。完整演示见 [Phase 2 验收](docs/phase-2-report.md)。

### 手动执行四个新命令

在本地演示中，发布端与运行端使用同一台机器。真实部署时需要通过受信任的渠道独立配置公钥。开发私钥未加密，仅保存在发布端，勿上传。

```sh
demo=$(mktemp -d)
cli=./build/debug/modelshield-cli
printf abc > "$demo/input"
"$cli" keygen "$demo/keys"
"$cli" pack-signed "$demo/input" "$demo/demo.mspkg" demo v1 "$demo/keys/publisher.pem"
"$cli" verify "$demo/demo.mspkg" "$demo/keys/publisher.pub.pem" demo v1
"$cli" extract-signed "$demo/demo.mspkg" "$demo/output" "$demo/keys/publisher.pub.pem" demo v1
cmp "$demo/input" "$demo/output"
```

`verify` 和 `extract-signed` 的最后两个参数可同时省略。省略后不检查是否为本次部署指定的模型和版本。四个命令的 SDK 接口见 [signing.hpp](include/modelshield/signing.hpp)，签名实现见 [signature.cpp](src/signature.cpp)。手动示例会保留临时目录，推荐日常使用上面的自动演示。

## 运行原有的明文包示例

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
