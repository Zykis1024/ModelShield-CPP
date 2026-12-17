# Phase 0 · 本地环境与工程验收

[使用说明](../README.md) · [开发路线](../ROADMAP.md) · [Linux 验收记录](https://github.com/Zykis1024/ModelShield-CPP/actions/runs/49964840640)

验收对象为 `e64cd7f`。交付范围包括 C++20 核心库、CLI、构建预设、文件资源管理和 CI。测试数据只用空临时文件，不涉及模型、私钥或外部推理服务。

## 从干净源码复现

仓库根目录运行以下命令。三个构建目录各自独立，测试在 Release 下也检查退出值。

```sh
set -e
for preset in debug release sanitize; do
    cmake --preset "$preset"
    cmake --build --preset "$preset" --parallel 2
    ctest --preset "$preset"
    "./build/$preset/modelshield-cli" version
done
```

| 环境 | Debug | Release | Sanitize |
|---|---|---|---|
| macOS ARM64 · Apple Clang 21 · CMake 4.5.1 · Ninja 1.13.2 | 8/8 | 8/8 | 8/8 |
| GitHub Actions · ubuntu-24.04 | 通过 | 通过 | 通过 |

本机记录每个预设的测试数，Linux 记录工作流作业结论。每种构建使用相同的 8 项检查。因此不把重复执行累计为不同的测试用例。

## 八项检查

| 名称 | 观察点 |
|---|---|
| core.version | SDK 返回 CMake 项目声明的版本 |
| core.file_move | 文件由唯一所有者管理，移动后原对象为空，新对象仍能读取 |
| core.file_early_return | 空文件触发提前返回，函数退出后描述符已关闭 |
| cli.version | 标准输出精确匹配版本，退出 0 |
| cli.help | 帮助信息走标准输出，退出 0 |
| cli.missing | 缺少命令，退出 2 |
| cli.unknown | 未知命令，退出 2 |
| cli.extra | 额外位置参数，退出 2 |

无效命令还会校验标准输出为空、标准错误为帮助文本。文件关闭测试使用 POSIX 描述符，当前范围是 macOS 和 Linux。Sanitize 开启 ASan 和 UBSan，结果只覆盖实际执行的路径。

## 失败演练和下一步

在独立临时克隆中，先跑通完整 Debug。仅将 CTest 中 core.version 的期望值改为 `0.0.0-wrong`，单测打印 `Expected 0.0.0-wrong, got 0.0.1`，CTest 退出 8。恢复后重新配置，8 项全部通过。主项目没有保留故意失败的修改。

下一步先开发模型包格式。用合成字节测试固定文件名、长度边界和不支持的格式版本，再引入签名与加密。真实模型和 llama.cpp 留到开发阶段 4。此阶段不能用于保护实际模型。
