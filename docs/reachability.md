# 运行时依赖与体积复核 · Runtime dependencies

[Evidence producer](../tools/elf_facts.py) · [Graph replay](../tools/reachability.py) · [Tests](../tests/dependency_graph.py) · [Offline verification](supply-chain.md)

The Linux candidate builds with separate function and data sections and linker garbage collection. Each native runner independently reads the shipped ELF files and compares the server's dependency closure with library mappings observed during actual model inference. An import or a mapped library alone cannot establish that a particular function ran. No observation grants a VEX exception.

## 为什么推理服务需要压缩库

```mermaid
flowchart LR
    S[modelshield-server] --> C[libcrypto.so.3]
    S --> T[libssl.so.3]
    T --> C
    C --> Z[libz.so.1]
    C --> D[libzstd.so.1]
    S --> CPP[libstdc++.so.6]
    CPP --> M[libm.so.6]
    S --> M
```

上图只展示部分路径。两个压缩库来自 Debian 13 的 libcrypto。删除它们会破坏运行时依赖。服务镜像只保留服务、解释器、运行库和声明文件。模型权重由部署方提供，发布 CLI 留在交付包里。

## 证据如何产生

1. [构建](../Dockerfile)保持 CPU 模式、优化级别与 ELF 加固选项。编译时分离函数和数据段，链接时启用 `--gc-sections`。只裁剪链接器判断无需保留的段，不根据单次推理是否触发某个函数来删库。
2. `dist/build-evidence.json` 保存 Ninja 对象数、依赖边数、归一化依赖记录摘要、涉及 PBDS 头文件的对象数、两个目标的静态归档输入和 ELF 元数据。构建目录与时间戳不写入交付文件。链接输入只能表明归档参与链接。
3. [BinaryGuard v1](../contracts/binaryguard/v1/README.md)审计两个程序的身份与直接依赖。原生候选检查和后续审计从单层镜像重新读取每个 ELF，核对摘要、SONAME、DT_NEEDED、解释器和指定导入项。分析器对每个入口分别做广度优先遍历，记录最短引入路径，检查未解析依赖、重复名称和服务闭包外的库。程序根与 BinaryGuard 报告按路径及 SHA-256 绑定。
4. [容器验收](../tests/container.py)通过临时 Compose 配置启用 Linux 加载器观测。正常路径在加载前、加载后及成功生成后采样。坏签名、错误模型摘要和密钥权限异常各在加载前和失败后采样。使用 [dl_iterate_phdr](https://man7.org/linux/man-pages/man3/dl_iterate_phdr.3.html) 记录库相对路径，排除主程序与内核 vDSO，不采集地址。每次集合必须与服务镜像内的库一致。普通启动默认关闭采样。
5. 各架构的 `reachability.json` 与 `bom.cdx.json`、`openvex.json` 一同受到签名索引保护。CycloneDX 的文件级边描述实际镜像，CLI 图仅展示在同一套库上的解析结果。外部主机的 CLI 加载器、临时加载后卸载的模块以及其他输入路径都需要单独核实。

## 解读四条待查项

| 观察范围 | 证据 | 不能据此确认的事项 |
| --- | --- | --- |
| GCC 14 · 102010 | Ninja 记录中引用 PBDS 头文件的对象数 | 其他构建选项及所有模板实例的行为 |
| GCC 14 · 95619 | 对齐分配接口的动态导入 | 间接调用或库内部调用 |
| glibc · 146837 | 消息目录接口的动态导入 | 部署环境和区域设置 |
| glibc · 146838 | 宽字符转换接口的导入方和引入路径 | 特定字符集与输入是否触发转换 |

表内编号省略 CVE-2026- 前缀。[复核表](../contracts/vex/review.json)继续控制处置结论。观测仅补充 OpenVEX 的说明，缺少引用不会自动变成 `not_affected`。签名绑定观测来源。离线命令重算图、体积、映射对照和 VEX，使用原生任务已核对的 ELF 记录，无需运行候选或加载模型。

## 独立复算

先用[对应提交的离线验证器](supply-chain.md)校验完整交付，再读取报告。以下命令在源码根目录执行。

```bash
python3 -I tests/dependency_graph.py
python3 -I - <<'PY'
import json
from pathlib import Path
for arch in ("amd64", "arm64"):
    report = json.loads((Path("delivery") / arch / "reachability.json").read_bytes())
    print(arch, report["sizes"])
    for path in report["graphs"]["bin/modelshield-server"]["paths"].values():
        print(" -> ".join(path))
    print(report["signals"])
PY
```

[对照记录](../contracts/footprint.json)取自[上次完整验收](https://github.com/Zykis1024/ModelShield-CPP/actions/runs/50571813090)中独立验签的两个原始归档。按架构比较 stripped ELF 文件长度和清单内运行时普通文件的字节总和。后者包含许可证，不含镜像压缩开销、构建层、外部模型或进程内存。差值包含本次全部代码改动，不能单独归因于某一链接参数。
