# ModelShield-CPP · 公开前审查记录

本次快照以 [基线提交](https://github.com/Zykis1024/ModelShield-CPP/commit/2281c01c79aafbdf0d320b50f518b66a8d372f65) 为界。审查时仓库为私有。本记录只说明核查范围和结果，不授权改变可见性或发布二进制。

| 核查面 | 快照 |
| --- | --- |
| Git 引用 | main，无标签，共 14 个可达提交、221 个不同文件对象 |
| 身份与文件 | 作者和提交者使用 GitHub noreply 地址。未发现 LFS 指针、受跟踪的密钥文件或个人工作目录 |
| GitHub 记录 | 无 Issue、PR、相关评论、提交评论和 Webhook。仓库级 Actions 变量、密钥名称、环境和缓存清单均为空 |
| Actions | 查看 14 次运行的日志归档，逐项校验 3 个可用制品的 SHA-256 并递归检查内容 |
| 权限 | 默认令牌只读，禁止 Actions 批准 PR。工作流为 `contents: read`，检出不保留凭据。仓库允许所有 Actions，未在设置层强制 SHA 固定 |

## 结论与限制

- Gitleaks 首次扫描命中 1 条。人工复核 [历史解析代码](https://github.com/Zykis1024/ModelShield-CPP/blob/a2b6824e624519e476143f7b3601ac89cc6217a1/src/signature.cpp#L45-L46) 后确认只有 PEM 边界标记。根目录 .gitleaksignore 只记录该提交、文件、规则和行号的指纹。新增内容仍需扫描。
- 无 GitHub Release。已复核两份 Linux 候选包及一份独立收据，包含嵌套归档、镜像层、许可文件和可读 ELF 字符串。未发现随包的模型权重、真实凭据或个人工作目录。
- 新构建扩大了交付文件清单。复验历史三仓记录时使用表中基线检出，BinaryGuard 的历史联合脚本固定了当时 tools/release.py 的摘要。新包需要重新审计。
- 制品中的邮箱命中来自第三方声明或系统库。审查使用文件名、路径和凭据模式检查及 Gitleaks 8.30.1。仅静态检查归档内容，未执行下载的程序。未读取密钥值。结果不覆盖已过期制品、不可达对象、外部副本或未来变更，也不能排除未知格式的敏感信息。

## 如何复查

在受信任的完整检出中运行。先核对远端引用与本地引用，确认标签和分支齐全。只分享汇总结论，避免上传扫描原文。

```sh
git ls-remote --heads --tags origin
git rev-list --all --count
git rev-list --objects --all --no-object-names | git cat-file --batch-check='%(objecttype)' | grep -c '^blob$'
python3 -I tools/repository_check.py
gitleaks git . --log-opts="--all --full-history" --redact=100 --no-banner
```

提交检查会拒绝本地配置、常见模型和归档、ELF、LFS 指针、私钥正文、个人目录、链接、子模块及超过 5 MiB 的单文件。扫描历史和暂存区无法覆盖 GitHub 日志与附件，后者需另查。

## 更改可见性前

- [ ] 对目标提交重跑两项检查，人工复核新作者、文件名、截图元数据、示例、文档链接、忽略规则和所有可达引用。若发现凭据先撤销或轮换，再处理副本。
- [ ] 分页复查 Issues、PR、评论、发布说明、附件、日志与制品。核验摘要后在隔离目录静态检查嵌套归档。核对本次快照之后的新增记录和无法再取得的记录。
- [ ] 逐项检查 [第三方组件](../../THIRD_PARTY.md)、归属、对应源码和二进制分发条件。只发布可核验的脱敏摘要。
- [ ] 复核 [Actions 工作流](../../.github/workflows/ci.yml) 的权限、依赖固定、PR 来源和制品保留期，确认[私下反馈方式](../../SECURITY.md)可用。参照 [GitHub Actions 安全指南](https://docs.github.com/en/actions/reference/security/secure-use) 和 [GitHub 可见性说明](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/managing-repository-settings/setting-repository-visibility)，由维护者单独确认是否公开。
