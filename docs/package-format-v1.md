# modelshield-plain v1 · 开发模型包

[首页](../README.md) · [C++ 接口](../include/modelshield/package.hpp) · [测试](../tests/packages.py)

用一个目录携带一个文件和一份清单。目录后缀建议用 `.mspkg`。原始文件作为字节流处理，无需模型框架。只允许下面两个固定名称的普通文件，额外文件、缺失成员、成员符号链接都会导致检查失败。

| 文件 | 内容 | 限制 |
|---|---|---|
| `weights.bin` | 输入文件逐字节副本 | 1 至 68,719,476,736 字节，含两端 |
| `manifest.json` | 单行 ASCII JSON，最后一个字节为 LF | 1 至 4096 字节，含两端 |

对 `printf abc` 生成的三个字节，以 `demo` 和 `v1` 打包后得到的完整清单如下。

```json
{"format":"modelshield-plain","version":1,"model_id":"demo","model_version":"v1","payload":"weights.bin","bytes":3,"sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}
```

## 编码规则

- 清单限定为上例的精确字段顺序和标点。无 BOM、无额外空格、无转义，无重复或未知字段。最后必须有且只有一个换行 LF。通用 JSON 格式化后可能不再符合 v1。
- `format` 固定为 `modelshield-plain`，`version` 是格式版本，固定为数字 1。模型版本与程序版本独立于格式版本。
- `model_id` 和 `model_version` 均符合 `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`。仅作标签，不能作为文件路径。
- `payload` 固定为 `weights.bin`。长度使用无前导零的十进制整数，单位为字节。SHA-256 覆盖全部原始字节，使用 64 个小写十六进制字符。
- v1 不接受 `manifest.sig` 或其他算法扩展。[签名格式](signed-format-v1.md)使用独立的标识与解析入口，不能把签名验证失败的包回退成明文包。

## 读写和信任边界

`info` 读取输入文件。`pack-plain` 一边复制一边计算摘要，写完权重后写清单。`inspect` 和 `extract-plain` 先核对目录成员、清单大小和字段，再核对文件长度及内容摘要。复制和计算使用同一输入句柄，分块缓冲为 64 KiB。摘要通过 OpenSSL EVP 计算。

打包和导出均要求父目录存在、目标不存在。程序先在目标同级的私有临时目录写入文件，检查写入与关闭结果，随后通过 macOS 或 Linux 的排他重命名发布。导出时先把明文写到临时文件，全部检查完成后才发布该文件。若目标已存在则报错。普通错误会尝试清理，强制结束、磁盘故障和断电可能留下 `.modelshield-*` 目录。没有断电持久化承诺。

假定父目录受信任、文件在操作期间保持静止。输入和包成员按最后一级路径拒绝符号链接，不检查整条祖先链或硬链接，不提供并发改写下的快照。目录中的隐藏文件也被视为额外成员。包目录与新文件分别按 0700 和 0600 申请权限，可被 umask 进一步收紧。

**一致性检查不能证明来源。** 同时替换文件与清单中的摘要，检查仍可能通过。首版不检查 GGUF 结构、模型质量或发布授权，不能把检查结果用于生产推理准入。避免使用真实敏感权重。

## 调用和错误

通过 [SDK](../include/modelshield/package.hpp) 调用时，文件检查返回 `FileInfo`，包操作返回 `PlainPackage`，格式和文件错误抛出 `PackageError`。成功的 CLI 输出仅包含 JSON 和末尾换行。参数错误返回 2，包或文件处理错误返回 1，标准错误输出错误码。

| 例子 | 含义 |
|---|---|
| `invalid_metadata` / `invalid_size` | 非法标签、空文件或长度越界 |
| `missing_entry` / `unexpected_entry` | 目录成员不符合约定 |
| `invalid_manifest_size` / `invalid_manifest` / `invalid_digest` | 清单大小、编码或摘要格式有误 |
| `unsupported_format` / `unsupported_version` | 未知包类型或格式版本 |
| `size_mismatch` / `digest_mismatch` | 实际文件与清单长度或摘要不符 |
| `destination_exists` / `publish_failed` | 目标已存在或系统无法完成独占发布 |
| `open_failed` / `invalid_file` / `invalid_directory` | 路径不可读、文件类型不符或包目录无效 |
| `read_failed` / `write_failed` / `hash_failed` | 读取、写入或摘要计算失败 |
