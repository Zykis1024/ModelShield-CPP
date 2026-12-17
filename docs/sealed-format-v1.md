# modelshield-sealed v1 · 签名加密包

[首页](../README.md) · [SDK](../include/modelshield/sealed.hpp) · [流实现](../src/sealed_stream.cpp) · [验收记录](phase-3-report.md)

一个包对应一个权重文件。发布端负责生成加密流并签发清单。运行端预置可信公钥和独立的数据密钥。包内不包含密钥。包的持有者仍能看到模型名、版本和长度。

## 三种命令入口

| 格式 | 写入 | 检查 | 导出 | 权重 |
|---|---|---|---|---|
| modelshield-plain | pack-plain | inspect | extract-plain | 明文，仅检查摘要 |
| modelshield-signed | pack-signed | verify | extract-signed | 明文，签名覆盖清单 |
| modelshield-sealed | pack-sealed | verify-sealed | extract-sealed | 分块加密，签名覆盖清单 |

格式和算法固定，入口不自动降级。旧的 `verify` 和 `extract-signed` 不接受密文包。签名与加密分别使用 Ed25519 和 [libsodium secretstream XChaCha20-Poly1305](https://doc.libsodium.org/secret-key_cryptography/secretstream)。

## 密钥分工

| 文件 | 使用者 | 约束 |
|---|---|---|
| `publisher.pem` | 发布端 | 签名私钥，沿用[签名包约定](signed-format-v1.md)，仅在发布端保管 |
| `publisher.pub.pem` | 运行端 | 由独立可信渠道提供的验证公钥，不能从待验包选择 |
| `release.key` | 发布端与获准解密的运行端 | 由 `data-keygen` 随机生成的 32 字节原始密钥，单独安全交付。不能用密码文本代替 |

开发密钥文件未加密。数据密钥写入全新目标，使用 0600 权限，读取时检查文件归属、权限、类型和长度。拒绝数据密钥作为打包输入，拒绝运行密钥与包成员指向同一文件。路径作为 CLI 参数，密钥内容不进入日志或清单。发布方公钥与身份的绑定、数据密钥分发、轮换、吊销和备份由部署者负责。建议每个发布版本独立分配数据密钥。

## 目录、清单和流

目录仅含 `manifest.json`、`manifest.sig`、`weights.bin` 三个普通文件。签名文件为 64 字节二进制 Ed25519 分离签名，覆盖清单全部原始字节。清单上限 4096 字节，使用固定字段顺序、无额外空白的单行 ASCII JSON，结尾一个 LF。模型 ID 和模型版本沿用[标签规则](package-format-v1.md)。下列字段按序排列。

| 字段 | 固定值或约束 |
|---|---|
| format、version | `modelshield-sealed`、整数 1 |
| signature、cipher | `Ed25519`、`secretstream-xchacha20poly1305` |
| chunk_bytes、plaintext_bytes | 固定 65536，明文长度 P 为 1 至 68,719,476,736 字节 |
| model_id、model_version | 模型标识和发布版本 |
| payload、bytes | `weights.bin`，整个密文文件长度 C |
| sha256 | 对整个密文文件计算的 SHA-256，64 个小写十六进制字符 |

`weights.bin` 开头是 24 字节的新随机流头，其后按顺序写入密文块，无额外长度前缀。设块数 N = 1 + floor((P − 1) / 65536)，则 C = 24 + P + 17 × N。每个密文块比对应明文长 17 字节。最后一块必须携带 FINAL，之前的块只能携带 MESSAGE。若 P 恰好为整块大小，最后一个整块直接带 FINAL，不追加空块。

每块都用同一份额外认证数据。下面是模型 demo、版本 v1、明文长 65537 时的字节序列，`\n` 表示单个 LF。模型标识、版本和十进制长度都来自已验证的清单。

```text
modelshield-sealed/v1\ndemo\nv1\n65537\n
```

## 验证与失败处理

1. 检查目录和长度上限，用包外公钥验证清单原始字节。再解析同一缓冲区，检查格式、算法、长度公式和可选的模型 ID 与版本。
2. 对照实际密文文件大小后读取数据密钥。每块都要通过认证，明文长度和标签必须与预期一致。读取到声明长度后检查 EOF 和整个密文的摘要。只需顺序读取一次密文。
3. `verify-sealed` 只在进程内验证，不创建明文输出。`extract-sealed` 重新验证每块，通过的块写入私有暂存文件。所有检查及关闭成功后才发布最终明文文件。目标已存在则拒绝覆盖。
4. 错误时尝试清理暂存内容，标准输出为空，标准错误返回稳定错误码。使用 `sodium_memzero` 清理自有密钥缓冲、流状态和明文块。普通退出清理无法保证断电或强杀后的残留清除。输出明文、系统缓存、交换区和进程内存仍应在可信环境管理。

| 典型错误码 | 含义 |
|---|---|
| signature_invalid、release_mismatch | 发布来源或模型版本不符合预期 |
| unsupported_cipher、unsupported_chunk_size、invalid_size | 清单参数不符合格式 |
| invalid_data_key、data_key_permissions | 数据密钥长度或权限不符合要求 |
| authentication_failed | 数据密钥、认证数据或密文不匹配 |
| invalid_stream | 已认证块的明文长度或标签序列不符合规定 |
| size_mismatch、digest_mismatch | 文件长度或密文摘要与签发清单不一致 |

首版假设父目录受信任、文件操作期间保持静止。它不判断 GGUF 内容是否有效，也不防止获授权主机读取运行时明文。版本匹配支持精确选择，不保存单调版本状态。
