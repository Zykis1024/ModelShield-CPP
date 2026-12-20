# ModelShield-CPP changelog · 版本记录

[English](README.md) · [中文](README.zh-CN.md) · [Release notes](docs/release/README.md)

## Unreleased · main

- Added [identity controller failover](docs/issuer-recovery.md). The v12 index binds controller terms, encrypted checkpoint digests and replay across two process exits.

- Added [automatic workload renewal and isolated grant signers](docs/workload-identity.md). The v11 index binds live rotation, process continuity, retired identities and failure recovery.

- Added [TLS 1.3 inference and request authorization](docs/inference-channel.md) for consensus mode. The v10 index binds grant replay tests and paired connection timings.

- Added [mutual TLS, scoped etcd roles and live certificate rotation](docs/control-identity.md). The v9 index binds identity refusals, four distinct leaf fingerprints and the pinned release revision.

- Added a [three-member etcd drill](docs/consensus.md) with two gateways. The v8 index binds fenced promotion, global drain and partition recovery on each architecture.

- Added [trusted rolling upgrades](docs/rolling-upgrades.md), read-only replica snapshots and conditional promotion. The v7 index binds the ordered recovery drill and its measurements.

- Added [continuous runtime checks and quarantine](docs/isolation.md). The v6 index binds the live CPU drift and monitor interruption drill on both architectures. Use the matching revision for earlier evidence.

- Added [ELF dependency paths, native loader snapshots and release size comparisons](docs/reachability.md). The v3 index binds these records to both signed archives. Earlier candidates require their original verifier.

- Migrated the Linux candidate to Debian 13. [OpenVEX and SBOM change records](docs/remediation.md) bind the earlier signed baseline to each new candidate. The v2 index requires the verifier from the matching revision.

- Added [native AMD64 and ARM64 verification](docs/supply-chain.md), CycloneDX inventories, dependency policy, GitHub build provenance and an offline verifier for the original archives.

- Added [managed sealed v2 loading](docs/publisher-trust.md), publisher rotation and revocation, persistent replay protection and one-use recovery receipts. Existing v1 packages keep their original stateless behavior. Rebuild C++ consumers for the expanded policy and metadata structs.
- Added a [disposable trust demo](examples/trust_demo.py), SDK refusal tests, live HTTP restart coverage and [paired Qwen measurements](experiments/trust/qwen.json).

- Added the optional [gateway integration](docs/phase-9-report.md), the [BinaryGuard v1 contract](contracts/binaryguard/v1/README.md) and per-host tool locks. The later [joint verification](https://github.com/Zykis1024/BinaryGuard/blob/main/docs/phase-5-report.md) used the original 0.0.9 candidates.
- Added bilingual guides, a [model-free demo](examples/quickstart.sh), an independently replayable timing chart, CI documentation checks and notices in newly built candidates.

当前分支保留 0.0.9 的开发版本号。历史验收记录只覆盖当时的二进制文件，不代表当前分支已发行。

## 0.0.9 · Development candidate

[Build revision](https://github.com/Zykis1024/ModelShield-CPP/tree/277a0132b3cfb487336fd7302d820a7e9f14acbd) · [Container validation](docs/phase-8-report.md)

- Packaged the publisher CLI, inference server, minimal Linux runtime, inventory and checksums.
- Added offline archive verification and container smoke tests. No model weights or deployment keys are included.

## Earlier development milestones · 历史开发记录

- [CPU measurements and cancellation](docs/phase-7-report.md) · [Local HTTP](docs/phase-6-report.md) · [SecureModel SDK](docs/phase-5-report.md)
- [GGUF baseline](docs/phase-4-report.md) · [Sealed packages](docs/phase-3-report.md) · [Publisher signatures](docs/phase-2-report.md) · [File identity](docs/phase-1-report.md)
