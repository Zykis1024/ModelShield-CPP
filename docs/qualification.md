# Three-repository qualification snapshot

This is an unsigned development checkpoint. The [source inventory](../contracts/qualification-v2.json)
records three Git revisions. The ModelShield revision must be the direct parent of the freeze commit. The freeze commit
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

## Scope of the second inventory

| Source | Revision | Qualification scope |
|---|---|---|
| [Gateway](https://github.com/Zykis1024/SecureLLM-Infra-Lab/pull/46) | bb5eb17a063da9093efa14c76bbed768bd4444db | Default tests, four-gateway Redis recovery, two synthetic shards and cold recovery |
| [BinaryGuard](https://github.com/Zykis1024/BinaryGuard/pull/4) | d80610b44d4734d656ac851090a08fd5d216ddc5 | Native CLI, linked IR checks and CMake evidence |
| [ModelShield](https://github.com/Zykis1024/ModelShield-CPP/pull/19) | 2ce83e458fe92f7cb30c12b141f1d06ceb0f32bc | Secure loading, CPU residency, native and independent Clang builds |

The [first inventory](../contracts/qualification-v1.json) remains historical.
Replay it using the original freeze checkout. The published BinaryGuard
archive is unchanged. The source-built comparison now also tests the
[Clang evidence collector](build-audit.md) separately. The release
workflow requires the Clang job as well as both native architectures.

Four open Debian observations remain in the vendor review. A green
diagnostic build does not authorize publication. Release eligibility
requires a fresh main-branch evaluation with no blockers. CPU sharing
and pipelined reads remain opt-in. The gateway's offline intent experiment
does not affect live policy. Synthetic shard recovery uses service
checkpoints between isolated machines and does not test live replication.
