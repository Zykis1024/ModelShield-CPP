# Security policy · 安全反馈

维护范围为 `main` 上的模型包签名、解密、临时明文、可信公钥、HTTP 服务和交付链。历史实验与候选版供复核，未承诺长期维护或响应时限。

- 将签名私钥、解密密钥和受信公钥配置分开管理。用临时生成的测试材料复现，不上传模型包、权重、明文、请求内容或服务日志。
- 仅在受控的本机环境使用示例服务。加密不能阻止已获主机权限的进程读取运行时明文，签名也不保证模型行为安全。

## 私下报告 · Private reporting

若 GitHub 已提供 [Report a vulnerability](https://github.com/Zykis1024/ModelShield-CPP/security/advisories/new)，请使用该入口。若不可用，请仅向维护者 @Zykis1024 请求私下联系方式，等待建立私密渠道后再提供细节。请勿通过公开 Issue、PR、工作流输出或附件披露问题。

请提供受影响的提交、平台、组件、影响范围与脱敏后的现象。发现凭据泄露时，先撤销或轮换，再检查历史、日志及制品副本。

We maintain `main`. Historical builds are for reproduction. Use disposable data and keys. Keep weights, keys, prompts and logs private. Host compromise and model behavior are outside the protection of package encryption and signatures. Use the private reporting link above when available. Otherwise request a private channel from the maintainer without sharing details. Include the commit, platform, impact and sanitized symptoms only. Revoke exposed credentials immediately.

[审查记录与再检查清单](docs/release/privacy.md)
