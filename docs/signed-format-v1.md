# modelshield-signed v1 · 发布来源验证

[首页](../README.md) · [SDK](../include/modelshield/signing.hpp) · [验收记录](phase-2-report.md) · [明文包 v1](package-format-v1.md)

## 先确定信任谁

发布端持有 Ed25519 私钥。运行端通过已受信任的配置渠道预置验证公钥，并决定期望的模型 ID 和版本。**验签只能把清单与给定公钥关联起来。** 公钥和发布方身份的对应关系由部署者建立。把未经核实的下载包和旁边的公钥一起接受，无法建立这层信任。

`keygen` 在新目录生成未加密的 PKCS#8 私钥 `publisher.pem` 和 SPKI 公钥 `publisher.pub.pem`，均为 PEM，目录和文件请求权限分别为 0700、0600。用于本地开发。签发时要求私钥所有者是当前有效用户且组和其他用户均无权限。拒绝符号链接、非普通文件、多个 PEM 块、非 Ed25519 密钥和超过 4096 字节的密钥文件。密钥内容不进入参数、打印输出或模型包。命令行只接收文件路径。不要将私钥复制给运行端。正式环境还需独立管理私钥存储、分发、轮换与撤销。

## 一次发布

| 操作 | CLI 参数 | 成功结果 |
|---|---|---|
| 生成开发密钥 | `keygen NEW_KEY_DIR` | 新建目录和密钥文件，打印算法和创建结果 |
| 签发新包 | `pack-signed FILE PACKAGE MODEL_ID MODEL_VERSION PRIVATE_PEM` | 复制输入并计算 SHA-256，写入清单和分离签名 |
| 完整验证 | `verify PACKAGE TRUSTED_PUBLIC_PEM [MODEL_ID MODEL_VERSION]` | 通过后打印清单 |
| 验证并导出 | `extract-signed PACKAGE OUTPUT TRUSTED_PUBLIC_PEM [MODEL_ID MODEL_VERSION]` | 重新完整验证，成功后发布目标文件并打印清单 |

期望模型 ID 和版本必须同时传入或同时省略。建议部署时传入这两个值，按字符串精确匹配。省略时，任意由指定公钥对应私钥签发且符合 v1 约定的版本都能被接受。精确匹配没有保存历史最高版本，无法自动阻止旧版本回退。

SDK 的 `generate_publisher_keys`、`pack_signed`、`verify_signed`、`extract_signed` 与 CLI 对应。可选策略是 `ExpectedRelease{"demo", "v1"}`。`SignedPackage` 只承载元数据。需要实际使用文件时，调用 `extract_signed` 完成校验和导出，不要把先前一次 `verify` 的输出当成下一次打开文件的许可。

## 格式与签名范围

目录中必须恰好有三个普通文件。多余成员也会导致拒绝。

| 文件 | 字节约定 |
|---|---|
| `weights.bin` | 明文权重，沿用 1 字节至 64 GiB 的范围 |
| `manifest.json` | 1 至 4096 字节，严格的单行 ASCII JSON，末尾恰好一个 LF |
| `manifest.sig` | 对原始清单字节生成的 64 字节 Ed25519 分离签名，直接保存二进制 |

对输入 `abc`、模型 ID `demo` 和版本 `v1`，下面这行加末尾 LF 即为完整签名输入。

```json
{"format":"modelshield-signed","version":1,"signature":"Ed25519","model_id":"demo","model_version":"v1","payload":"weights.bin","bytes":3,"sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}
```

字段次序、标签字符、数值和小写摘要采用[既有编码规则](package-format-v1.md)。签名覆盖格式标识、算法、模型标识、版本、文件名、实际字节数和摘要。更改换行或重新排版也会改变签名输入。复用现有 OpenSSL 依赖，按 [Ed25519 接口说明](https://docs.openssl.org/3.0/man7/EVP_SIGNATURE-ED25519/) 对整个清单调用一次 EVP 签名或验证。SHA-256 只用于权重摘要。

## 验证顺序

1. 固定目录成员，限制清单和签名大小。读取时不根据包内字段决定算法、路径或公钥。
2. 打开调用者指定的包外公钥。拒绝与任一包成员指向同一设备和 inode 的公钥。
3. 用 Ed25519 验证清单的原始字节。成功后才解析同一块缓冲区。拒绝错误格式、版本、算法和重复字段。
4. 若给定期望发布信息，先检查它。随后打开权重，对长度和 SHA-256 做独立核对。签名正确但权重不匹配时，整个包仍被拒绝。
5. 导出时一边计算摘要一边写入私有暂存文件，检查完成并成功关闭后再排他重命名。普通失败会尝试清理，不覆盖已有目标。沿用 Phase 1 的受信任父目录、静止文件、正常进程退出等假设。

任何失败都不回退到 `inspect` 或 `extract-plain`。明文入口拒绝签名包，签名入口拒绝明文包。成功返回 0，参数错误返回 2，处理失败返回 1。处理失败的标准输出为空。

| 典型错误码 | 定位 |
|---|---|
| `invalid_key`、`private_key_permissions` | 密钥类型、编码、长度或私钥权限错误 |
| `key_is_payload`、`key_in_package` | 私钥与签发输入或验证公钥与包成员指向同一文件 |
| `invalid_signature_size`、`signature_invalid` | 签名长度错误或原始清单未通过公钥验证 |
| `unsupported_signature`、`unsupported_version` | 已签名的清单不符合约定 |
| `release_mismatch` | 包的模型 ID 或版本与期望不符 |
| `size_mismatch`、`digest_mismatch` | 权重与已签名清单不一致 |

签名不能保护权重机密性，也不验证 GGUF 格式、模型行为或质量。使用 [Phase 3 加密包](sealed-format-v1.md) 可通过独立的数据密钥进行认证加密。
