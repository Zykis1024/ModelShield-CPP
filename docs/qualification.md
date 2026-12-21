# Three-repository qualification snapshot

This is an unsigned development checkpoint. The [source inventory](../contracts/qualification-v1.json)
records three Git revisions before the freeze commit. The freeze commit
adds the inventory and its four listed supporting files. It leaves the
runtime at the recorded revision. Trust the freeze commit through an
independent channel before using its inventory. No automatic merge, tag,
signature or deployment is part of this procedure.

## Replay

Use the freeze commit of ModelShield-CPP with full history and check out
the recorded gateway and BinaryGuard revisions alongside it. Run from the
ModelShield-CPP directory with Python 3.11+ and Git.

```sh
python3 -I tests/qualification.py
python3 -I tools/qualification.py ../SecureLLM-Infra-Lab ../BinaryGuard
python3 -I tests/queue_soak.py
```

The verifier reads regular files from Git objects without executing their
contents. It hashes the domain separator, mode, length-prefixed raw path
and length-prefixed bytes in Git tree order, including empty files. It
also checks checkout and index differences, external source pins, and the
four supplemental blobs. Untracked files, dependencies and ignored build
products are outside this source digest. Start from fresh clones for
build verification. The freeze inventory does not hash itself. The
checker reports its digest separately. Pushes marked `[freeze]` run this
check with pinned sibling checkouts. This historical snapshot does not
require future development commits to retain these exact files.

## Reproduction record

The three clean clones on macOS ARM64 reused the installed toolchains
and Python environment. No existing CMake build directories were copied.

| Source | Revision | Local result |
|---|---|---|
| [SecureLLM-Infra-Lab](https://github.com/Zykis1024/SecureLLM-Infra-Lab/pull/45) | b1ea652 | 1,676 default tests, no skips, Ruff checks passed |
| [BinaryGuard](https://github.com/Zykis1024/BinaryGuard/pull/3) | f5daf09 | Debug 23, Release 24, sanitizer 23 |
| [ModelShield-CPP](https://github.com/Zykis1024/ModelShield-CPP/pull/18) | 2dcf5e6 | Debug 66, Release 67, sanitizer 66 |

Counts overlap across build configurations. The native Linux workflow
also covers real model execution, two independent builds per architecture,
two audits of each candidate, and source-built BinaryGuard comparison.
The [first paired run](https://github.com/Zykis1024/ModelShield-CPP/actions/runs/50707642743)
passed these checks while the dependency policy blocked release.

| Phase | Evidence |
|---|---|
| 39 | Shared strict decoders, consistent file identity, local coverage baselines |
| 40 | [Scratch reserve and three model sizes](scale.md) |
| 41 | Two independent verified contexts and bounded queue tests |
| 42 | [Replay from compiler IR to ELF](https://github.com/Zykis1024/BinaryGuard/blob/f5daf095351c241b90445cedc71ce0a46f216914/docs/ir-evidence.md) |
| 43 | [Compiler and architecture matrix](https://github.com/Zykis1024/BinaryGuard/blob/f5daf095351c241b90445cedc71ce0a46f216914/docs/compiler-matrix.md) |
| 44 | [Bilingual paired controls](https://github.com/Zykis1024/SecureLLM-Infra-Lab/blob/b1ea652119e14da52088f3fabde7344ff85659e2/docs/context-evaluation.md) |
| 45 | [Planned Redis cutover and operator reconciliation](https://github.com/Zykis1024/SecureLLM-Infra-Lab/blob/b1ea652119e14da52088f3fabde7344ff85659e2/docs/distributed-quota.md) |
| 46 | [Late fencing and isolated recovery](recovery-install.md) |
| 47 | [Cross-gateway admission on native inference](shared-admission.md) |
| 48 | [One hour with 721 measured bursts](queue-soak.md) |
| 49 | [Fresh dependency clearance](clearance.md) and [workflow](https://github.com/Zykis1024/ModelShield-CPP/actions/runs/50716900603) |
| 50 | Three source snapshots and independent clean builds |

## Remaining limits

The newer BinaryGuard build checks the same bytes alongside the published
v1 auditor. The published archive remains pinned. The two-context mode
loads independent weights. Long-duration observations cover the default
single-context server. The Redis drill requires old-writer fencing. The
recovery drill uses separate filesystems under one host. The context
masking experiment is offline. Deployment still requires independent
review of outstanding findings and a fresh, eligible main-branch run.
