# 构建、推理与命令参考

[中文首页](../README.zh-CN.md) · [文档索引](README.md) · [English guide](guide.md)

以下命令均从仓库根目录执行。仅体验加密包时，安装下列依赖并运行 `sh examples/quickstart.sh` 即可。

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

需要对推理库和适配器一起做内存检查时，使用 [inference-sanitize 预设](phase-4-report.md#内存检查与跨平台复验)。

不下载权重时省略 `--model`，并在配置时传入 `-DMODELSHIELD_REAL_TESTS=OFF`。这样仍会编译推理入口并测试无效输入。Linux CI 在常规推送和拉取请求时检查推理构建与错误分支。手动运行工作流或推送含 `[gguf]` 标记的 main 提交会追加真实模型验证。

## 构建 Linux 开发候选包

先检查[运行时隔离要求](isolation.md)，需要 cgroup v2 和可锁页内存。在干净的 Git 检出目录中，以能使用 Docker 和 Compose 的非 root 用户运行。构建工具链使用 Debian 镜像，首次运行需要网络。准备好依赖后，编译阶段断网执行。

```sh
python3 -I tools/prepare_inference.py --model
python3 -I tools/release.py --smoke
python3 -I tools/release.py --verify dist
```

输出目录必须是新路径。已有 dist 时可用 `--output build/rc-next` 指定下一次输出，复核时传入同一路径。只运行 `--verify` 无需 Docker 或权重。推送含 `[container]` 标记的 main 提交或手动运行 CI 可生成短期保留的 Linux amd64 开发候选包。完整部署参数、资源限制和回滚办法见[阶段报告](phase-8-report.md)。

## 发布者信任管理与防回滚

完成 Debug 构建后，运行以下无模型演示。脚本在临时目录生成两把发布密钥和独立恢复密钥，验证密钥轮换和撤销、拒绝旧包、一次性回退以及重启。

```sh
python3 -I examples/trust_demo.py --cli build/debug/modelshield-cli
ctest --preset debug -R '^trust[.]'
```

使用 `pack-release` 创建 v2 包，部署时用 `trust-init` 初始化包外状态目录。推理程序和 HTTP 服务均须指定 `--trust-store DIR`。授权回退时再提供 `--recovery-file FILE`。命令 `admit` 会提交状态，适合部署验收。只检查签名和密文可使用 `verify-sealed`。详见[操作示例、故障恢复和性能数据](publisher-trust.md)。

## 一键验收与性能回归

在已准备权重和依赖的仓库根目录运行以下命令。脚本会离线校验输入、配置并构建 Release、执行 CTest，再用临时密钥打包并验证三条路径。所有服务仅监听本机回环端口，测试结束时退出。

```sh
python3 -I benchmarks/acceptance.py
```

完整实验包括 1,200 次连续请求，输出在 `build/acceptance/` 下的独立目录。每次保留 JSONL 逐次记录、JSON 汇总、SVG 图表和判定结果。可用 `--smoke` 快速验证功能。若只想查看已有结果，可执行下面的命令，无需模型、编译器或网络。

```sh
python3 -I benchmarks/acceptance.py --replay experiments/phase-7/observations.jsonl
```

在同一台机器上另跑完整实验时，可加 `--baseline experiments/phase-7/summary.json`。请使用与本机匹配的基线。工作量、CPU、内核、编译配置或依赖不一致时拒绝比较。详见[采样口径和回归阈值](phase-7-report.md)。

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

端口已占用时可用 `--port 0`，按首行日志中的端口更新请求地址。已有加密包的启动命令见 [HTTP v1](../contracts/http/v1/README.md)。只支持可信单机演示，服务未提供用户认证、TLS 或内容审核。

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

可直接运行 `sh examples/quickstart.sh` 构建独立 CLI 并启动同一演示。脚本在临时目录生成两类密钥，用 131,075 字节合成文件打包，移除临时签名私钥，验证并导出。还会检查签名被改、指定版本错误、数据密钥不匹配和末块损坏四种情况。发生任何一种错误，均不得发布明文。结束时自动清理演示目录。

| 命令 | 作用 |
|---|---|
| `data-keygen NEW_KEY_FILE` | 生成独立的 32 字节数据密钥。保存到仓库外的受限目录，建议使用 .key 后缀 |
| `pack-sealed FILE PACKAGE MODEL_ID MODEL_VERSION PRIVATE_PEM DATA_KEY` | 生成带签名的加密包 |
| `verify-sealed PACKAGE TRUSTED_PUBLIC_PEM DATA_KEY [MODEL_ID MODEL_VERSION]` | 先验签再完整验证密文，不导出明文 |
| `extract-sealed PACKAGE OUTPUT TRUSTED_PUBLIC_PEM DATA_KEY [MODEL_ID MODEL_VERSION]` | 全部验证通过后发布明文输出，不覆盖已有目标 |

签名密钥由原有 `keygen` 生成。部署时建议同时指定预期模型 ID 和版本。数据密钥独立于签名密钥，必须在包外安全交付。开发密钥文件未加密。导出涉及明文暂存，详见[密钥分工和限制](sealed-format-v1.md)。[SDK 接口](../include/modelshield/sealed.hpp) · [实现](../src/sealed_stream.cpp) · [性能实验](../benchmarks/sealed_io.py)

## 运行签名包演示（权重未加密）

```sh
python3 examples/signed_demo.py
```

脚本自动创建并清理临时测试密钥。对比相同权重和摘要被一起修改后，明文包与签名包分别如何处理。完整演示见 [Phase 2 验收](phase-2-report.md)。

### 手动创建与验证签名包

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

`verify` 和 `extract-signed` 的最后两个参数可同时省略。省略后不检查是否为本次部署指定的模型和版本。四个命令的 SDK 接口见 [signing.hpp](../include/modelshield/signing.hpp)，签名实现见 [signature.cpp](../src/signature.cpp)。手动示例会保留临时目录，推荐日常使用上面的自动演示。

## 运行明文包示例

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

成功时 `cmp` 无输出。检查结果见 [完整清单示例](package-format-v1.md)。模型源文件和包不要存入版本库。

## 从哪里开始读

- [package.hpp](../include/modelshield/package.hpp) 提供公开接口，[manifest.cpp](../src/manifest.cpp) 实现 v1 清单编解码，[package.cpp](../src/package.cpp) 负责文件读写与发布。
- [packages.py](../tests/packages.py) 使用独立的 JSON 与 SHA-256 实现核对 CLI 行为。

- [CMakeLists.txt](../CMakeLists.txt) 定义版本、目标和测试，`ModelShield::core` 将 C++20 和公开头文件路径传递给使用方。
- [version.hpp](../include/modelshield/version.hpp) 提供首个公开接口，[cli.cpp](../apps/cli.cpp) 展示调用方式。
- [file.hpp](../src/file.hpp) 在内部管理输入文件的唯一所有权，[core_tests.cpp](../tests/core_tests.cpp) 验证移动与提前返回时的关闭行为。
- [cli.cmake](../tests/cli.cmake) 逐项检查进程退出码、标准输出和标准错误。

本地权重、模型包、密钥和构建产物应与源码分开存放。仓库中不提交真实凭据、对话和模型文件。当前版本号用于开发验证，尚未发布 SDK。
