# Phase 8 · 容器化与版本交付

**ModelShield 0.0.9 开发候选版**　交付 Linux CLI、常驻服务、单层运行镜像、部署模板、依赖许可、全包校验和与实际运行证据。保留 0.0.8 的 HTTP v1 请求格式和默认回环监听。未发布公共镜像或正式版本，BinaryGuard 审计状态为 pending。

[路线图](../ROADMAP.md) · [发布入口](../tools/release.py) · [多阶段构建](../Dockerfile) · [Compose](../deploy/compose.yaml) · [接口](../contracts/http/v1/README.md) · [CI](../.github/workflows/ci.yml)

## 从干净检出构建

需要 Git、Python 3.9+、curl、支持 BuildKit 的 Linux 容器引擎和 Docker Compose v2 或更新版本。使用能访问本机 Docker 的普通用户。模型准备和首次工具链安装需要联网。预留数 GB 磁盘空间，Docker 需要能为服务提供 2 GiB 内存。

```sh
python3 -I tools/prepare_inference.py --model
python3 -I tools/release.py --smoke
python3 -I tools/release.py --verify dist
python3 -I tests/release.py dist
```

- 默认输出为 dist，只接受新目录。再次构建可用 `--output build/rc-next`，后续命令也需使用该路径。默认两路编译，资源充足时可加 `--jobs 5`。
- 没有模型时先运行不含 `--model` 的准备命令，发布入口省略 `--smoke`。此时仅构建和检查制品，release.json 中 tested 为 false，没有真实模型验收记录。
- 使用 `--smoke` 会重新载入导出的镜像，以 Linux CLI 生成临时密钥及加密包，移除签名私钥后独立验证。仅将加密包、验证公钥及数据密钥挂入服务。独立客户端容器通过服务名发起真实推理。每个场景使用新容器，结束后移除测试容器、网络和临时文件。构建和运行镜像保留在本机。
- 含 `[container]` 的 main 推送或手动 CI 在 Linux amd64 上构建、验收、归档、解包复验。成功后将 candidate-linux-amd64.tar.gz 保留在私有 Actions 制品中 7 天。按提交选择对应的 workflow run，下载解压后再解开 tar.gz，以保留 ELF 执行权限。

## 制品如何对应到源码

[构建脚本](../deploy/stage.py)使用固定摘要的 Debian bookworm-slim 多架构基础镜像。构建上下文从受版本控制的源文件和摘要已核对的 llama.cpp 归档单独生成。安装依赖后，断网执行编译和制品整理。关闭 GGML_NATIVE，采用 CPU Release 构建。Debian 软件包源会更新，实际依赖版本随制品记录，目前没有保证跨日期逐字节重建。

CLI 和服务在 strip 之后执行 readelf 检查，要求动态位置无关可执行文件、RELRO、立即绑定、不可执行栈和无 RPATH/RUNPATH。保留链接器生成的 Build ID 与最终文件的 SHA-256。服务及其动态加载器、运行库、许可文件进入 scratch 镜像。CLI 只在发布端使用。运行镜像不含命令解释器、包管理器、模型或密钥。

| 路径 | 用途 |
|---|---|
| bin/modelshield-cli、bin/modelshield-server | 实际交付的目标平台 ELF。在宿主 Linux 上直接执行还需对应系统库 |
| artifacts.json | schema 1，记录源码提交、架构、工具链、构建参数、基础镜像、依赖版本、ELF 角色、Build ID、大小、依赖与 SHA-256。runtime 数组列出运行镜像所有文件 |
| release.json | 版本、源码提交、架构、测试状态、镜像标签、构建机本地镜像 ID 和镜像配置摘要。后两者与仓库分发摘要含义不同 |
| runtime.tar、compose.yaml | 离线镜像及独立运行模板 |
| licenses/ | 上游及运行库许可和版权说明。模型权重不随包分发 |
| acceptance.json | 仅真实验收成功后生成。含构建身份、模型摘要、四个场景的 HTTP 与进程状态，正常回答只存摘要 |
| SHA256SUMS | 覆盖其余交付文件，便于核对复制和归档结果 |

离线校验只需源码仓库中的 Python 脚本和待验目录。程序核对文件集合、摘要、目标架构及提交一致性，再直接读取 runtime.tar 的配置和单层文件列表，对照实际文件和发布目录中的服务二进制。负向测试在副本中模拟程序变更、重新计算校验和后程序仍与清单不符、符号链接、多余文件、多余文件被重新计入校验和、镜像记录摘要错配。

校验和用于发现不一致，无法单独证明整个候选包来自可信发布者。部署前应从可信 GitHub 工作流核对提交和归档摘要。模型包签名只覆盖模型发布信息。后续 BinaryGuard 应直接读取已验证的 artifacts.json 和这两个最终 ELF，沿用[联调约定](integration-plan.md)。

## 用已有模型包部署

先从可信渠道取得同一架构的候选包和预期发布信息。下面示例假设已在仓库根目录放好 dist，外部目录中已有 demo、v1 对应的包和密钥。将三个路径改成实际绝对路径。在当前 shell 预先设置 MS_PAYLOAD_SHA256 为发布方提供的 64 位十六进制密文摘要，勿从待验证包反推期望值。

```sh
python3 -I tools/release.py --verify dist
docker image load -i dist/runtime.tar
export MS_IMAGE="$(python3 -c 'import json; print(json.load(open("dist/release.json"))["image_tag"])')"
export MS_UID="$(id -u)" MS_GID="$(id -g)"
export MS_MODEL_ID=demo MS_MODEL_VERSION=v1
export MS_PACKAGE=/srv/modelshield/release.mspkg
export MS_PUBLIC_KEY=/srv/modelshield/trust/publisher.pub.pem
export MS_DATA_KEY=/srv/modelshield/keys/data.key
docker compose -p modelshield -f dist/compose.yaml up -d --wait --wait-timeout 120
docker compose -p modelshield -f dist/compose.yaml exec -T modelshield /bin/modelshield-server --probe ready 8080
docker compose -p modelshield -f dist/compose.yaml down
```

- **运行身份**　默认 UID/GID 为 10001。示例覆盖为当前非 root 用户，适合该用户持有数据密钥的环境。以容器看到的属主为准，数据密钥仅允许属主访问，建议 0600。不同用户映射环境应修正挂载属主，避免放宽权限。模型、公钥、数据密钥分别只读挂载，签名私钥留在发布端。
- **资源约束**　只读根文件系统、移除 Linux capabilities、禁止提权、关闭 core dump。模板设置 2 GiB 内存、128 个进程或线程、两个 CPU 推理线程。明文模型上限 512 MiB，独立 tmpfs 为 544 MiB，属主与服务一致且权限 0700。SDK 创建后先解除文件名，再写入明文。此配置未覆盖宿主机管理员、内存转储或虚拟机快照等威胁。
- **访问边界**　仅 Compose 显式选择 internal 监听容器内全部 IPv4 接口。backend 网络设置 internal，未发布宿主机端口。服务地址为 http://modelshield:8080。仅允许受信任的同机服务加入该网络。HTTP v1 没有用户认证或 TLS。不要使用 host 网络或在公网启用 internal。
- **故障处理**　Docker 健康检查调用服务内置 ready 探针。加载失败时 live 仍成功，ready 返回失败。检查挂载权限、预期 ID、版本、摘要和签名，修复后重新创建容器。停机发送 SIGTERM，最多等待 45 秒。若需回滚，先停掉当前实例，选择之前获准的候选包和匹配的模型发布配置，重新验证并加载，更新 MS_IMAGE 和预期信息后重建，再检查 ready。服务不自动切换版本或回退到云端。

## 实测结果

本机使用 Docker Desktop 的 Linux arm64 引擎与固定 Qwen2.5-0.5B-Instruct Q4_K_M。服务端保持相同资源限制，三个异常场景各只改变一个条件。四次停机均收到 stopped 事件且退出码为 0。

| 输入 | 存活 | 就绪 | 推理 | 成功加载 | 推理尝试 |
|---|---:|---:|---:|---:|---:|
| 正常包 | 200 | 200 | 200 | 1 | 1 |
| 损坏签名 | 200 | 503 | 503 | 0 | 0 |
| 错误预期密文摘要 | 200 | 503 | 503 | 0 | 0 |
| 数据密钥权限为 0640 | 200 | 503 | 503 | 0 | 0 |

本机原生 debug、release、sanitize 各通过 52 项，inference 与 inference-sanitize 各通过 68 项。不同配置复用相同用例。Linux amd64 的结果和二进制随对应提交的 Actions 记录提供。完整记录由每次构建生成，避免把其他提交的构建身份写入当前源码。

## 下一阶段 · Phase 9 SecureLLM-Infra-Lab 网关联调

在网关显式开启 modelshield-local，保留默认 Mock 与已有云端路径。网关负责认证、限流、输入输出审核和请求关联，接入内部 HTTP v1，保留 finish_reason 并映射繁忙、超时和未就绪状态。验证未通过审核的请求不会进入模型、服务失败不会回退到云端。联合部署只开放网关入口，记录双仓提交、镜像与模型发布摘要及端到端验证结果。
