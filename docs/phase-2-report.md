# Phase 2 · 数字签名与发布来源验证

[签名格式](signed-format-v1.md) · [运行演示](../examples/signed_demo.py) · [测试源码](../tests/signing.py) · [Linux 构建记录](https://github.com/Zykis1024/ModelShield-CPP/actions/workflows/ci.yml)

开发版本 0.0.3。在 macOS ARM64 上使用 Apple Clang 21、OpenSSL 4.1.0、CMake 4.5.1、Ninja 1.13.2 和 Python 3.9.6。原有 21 项保留，新增 12 组签名测试和 1 个可直接运行的演示。Debug、Release、Sanitize 各通过同一套 34 项检查。Linux 的三个作业由对应 GitHub 提交触发，结果以工作流记录为准。

## 核心实验

在项目根目录构建 debug 后运行 `python3 examples/signed_demo.py`。脚本用临时目录生成密钥和 65,796 字节合成权重。签发后删除本次演示的私钥，运行端只用包外公钥。所有结果都有断言，失败时脚本退出非零。

| 输入 | 本机观察 |
|---|---|
| 原始签名包、预期 demo/v1 | 验签成功，导出文件与原文件逐字节相同 |
| 同一签名包、预期 demo/v2 | `release_mismatch` |
| 修改原始权重并同步更新无签名清单的 SHA-256 | Phase 1 一致性检查通过 |
| 对签名包做同样处理，保留原签名 | `signature_invalid`，未发布导出文件，也没有残留暂存目录 |

## 补充检查

- **独立工具交叉验证**　OpenSSL 命令行验证 SDK 签名，再由命令行生成另一对开发密钥并签名，由 SDK 验证。两条路径使用同一种密码库。
- **验证顺序**　清单错误与不可用权重同时存在时，先看到签名错误。用临时测试私钥签发不支持的版本、重复字段和非法长度，确认通过签名后仍检查清单。测试不依赖推理引擎。
- **密钥角色与隔离**　错误公钥、把私钥当成公钥、密钥算法错误、组合 PEM、私钥权限过宽、包内公钥和同文件硬链接均被拒绝。
- **完整性与退出行为**　签名缺失、截断、追加、内容改动和权重不匹配均拒绝。检查验证和导出两条路径的退出码、标准输出及目标文件。签名与明文入口不互相回退。

## 重跑

```sh
set -e
for preset in debug release sanitize; do
    cmake --preset "$preset"
    cmake --build --preset "$preset" --parallel 2
    ctest --preset "$preset" --output-on-failure
done
python3 examples/signed_demo.py
```

只跑本阶段可用 `ctest --preset debug -R '^signing\.'`。所有密钥仅在临时目录内为本次测试生成，不需要已有私钥和模型。

## 留到学习阶段的问题

1. 为什么要先验证原始字节，再解析同一份清单？
2. 同一发布方签发了多个模型时，公钥为何不足以指明要部署哪一个？
3. 如果运行端公钥也被替换，验签还能够证明什么？
4. 为什么后续加密仍需要保留签名，解密密钥应由谁持有？
