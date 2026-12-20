# ModelShield-CPP release notes · 交付说明

[Overview](../../README.md) · [Changelog](../../CHANGELOG.md) · [Review scope](privacy.md)

[Verify both current candidates offline · 双架构离线验证](../supply-chain.md)

## 0.0.9 · Development candidate

This repository distributes source. There is no stable SDK release, published container image or model download bundled with it. Start with the [model-free demo](../../README.md#five-minute-demo). The optional [locked inputs](../../inference/lock.json) are retrieved separately.

- **Historical build.** The [two Linux candidates](../phase-8-report.md) used [277a013](https://github.com/Zykis1024/ModelShield-CPP/tree/277a0132b3cfb487336fd7302d820a7e9f14acbd). Both received static checks with [BinaryGuard v0.5.0](https://github.com/Zykis1024/BinaryGuard/releases/tag/v0.5.0). Only ARM64 received the live gateway replay. The [joint report](https://github.com/Zykis1024/BinaryGuard/blob/main/docs/phase-5-report.md) identifies the exact versions.
- **New builds.** Use a clean checkout and [build a fresh candidate](../guide.md#measure-and-deliver). The workflow's optional Linux artifacts are short-lived development outputs. Check the commit, workflow, checksums, image and tests before using them. A candidate receipt does not authorize release. Repeat the [external audit](../../contracts/binaryguard/v1/README.md) for every new package.
- **Distribution.** Review the [license](../../LICENSE), [component notes](../../THIRD_PARTY.md), versions in `dist/artifacts.json` and notices in `dist/licenses/`. Keep credentials, plaintext, encrypted packages, private weights and raw conversations out of source and CI uploads.

Current candidates use the [Debian 13 remediation ledger](../remediation.md). The table below describes the historical Debian 12 build only.

## 运行库来源 · Runtime sources

The archived Debian bookworm builds record these binary package versions. The source package references below identify the corresponding Debian revisions. Use the actual manifest if versions differ, and retain the package copyright files and applicable source materials when redistributing a build.

| Runtime files from | Source package and revision |
| --- | --- |
| libc6 | [glibc 2.36-9+deb12u15](https://snapshot.debian.org/package/glibc/2.36-9%2Bdeb12u15/) |
| libgcc-s1, libstdc++6 | [gcc-12 12.2.0-14+deb12u1](https://snapshot.debian.org/package/gcc-12/12.2.0-14%2Bdeb12u1/) |
| libssl3 | [openssl 3.0.22-1~deb12u2](https://snapshot.debian.org/package/openssl/3.0.22-1~deb12u2/) |
| libsodium23 | [libsodium 1.0.18-1+deb12u1](https://snapshot.debian.org/package/libsodium/1.0.18-1%2Bdeb12u1/) |

## 中文说明

0.0.9 是开发候选版本。本仓提供源码与构建方法，模型和运行密钥由使用方另行准备。历史联调证据覆盖指定版本，两套架构都做了静态审计，真实网关复测仅在 ARM64 运行。

请从[中文命令参考](../commands.zh-CN.md)构建新候选包。工作流上传的候选包与收据均为短期测试产物。发布前须重新核验镜像、清单、许可和实际依赖版本，并以可信工具执行本次审计。旧收据不能为新构建授权。
