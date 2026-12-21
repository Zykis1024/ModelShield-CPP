# Three-repository acceptance

The [native workflow](../.github/workflows/native.yml) tests two Linux targets.
A [separate read-only comparison](../.github/workflows/ci.yml) consumes the
evaluated artifact by ID after assembly. It builds BinaryGuard from commit
`d80610b44d4734d656ac851090a08fd5d216ddc5` and checks the **same** CLI and
server bytes on amd64 and arm64, without launching either executable.
The original v1 release audit continues to use the pinned published tool.
The comparison job has no signing permissions. Its receipt feeds the separate
[dependency clearance check](clearance.md) before signing.

## Replay

Use a clean, trusted checkout of that BinaryGuard commit and run
`./tools/check.sh release` there. Set `BG` to its absolute directory.
Set `REV`, `ATTEMPT` (run ID followed by a colon and attempt number), and
`PIN` to the ModelShield revision, invocation and independently confirmed
index SHA-256. Extract the corresponding evaluated artifact to `delivery`.
See [risk review](risk-review.md) for archive identity and limitations.

```sh
python3 -I tools/candidate_comparison.py delivery \
  --tool "$BG/build/release/binaryguard" --source "$(git -C "$BG" rev-parse HEAD)" \
  --revision "$REV" --run "$ATTEMPT" --index-sha256 "$PIN"
```

The caller controls the local build. A revision argument alone cannot prove
binary provenance. CI checks out the pinned source into an empty directory.
The report records the resulting executable digest, the published revision,
gateway commit, per-program hashes, request outcome counts and dependency
decision. Each fresh audit gets a random run ID, an empty output location,
a time bound and full v1 validation. Its per-file results must match the
published audit. The additional 4 KiB layout profile checks all seven flags.
Missing coverage, different model or gateway revisions and inconsistent
policy evidence abort the comparison. This diagnostic assumes prior joint
verification. Release eligibility still requires all original supply checks.

## Recorded control

[Run 50654721998](https://github.com/Zykis1024/ModelShield-CPP/actions/runs/50654721998)
passed both native drills and assembly after a gateway lock correction.
The downloaded artifact matched the Actions SHA-256
`dc4a02647f253196b3e08730c27a650abaf4930e720704581edf0fdd0bf51473`.
The [local comparison](../experiments/acceptance/comparison.json) matched
all four executables and 76 observations per target. Relative to run
50651480699 the policy digest changed, the database was unchanged, and the
same four High findings remained pending on each target. The dependency
decision was **blocked**. No exception, tag or publisher authorization
was created. The short-lived CI archives expire. Fresh replays require
fresh inputs and pins.

## Change history

| Phase | Scope | Reviewed code locations |
| --- | --- | --- |
| 21 | Descriptor ownership, receipt bounds and recovery fencing | [Gateway d6bdccaa](https://github.com/Zykis1024/SecureLLM-Infra-Lab/commit/d6bdccaa3d26559385ea9cae40c989235bce16d4), [BinaryGuard 28984f0f](https://github.com/Zykis1024/BinaryGuard/commit/28984f0f60865da9db40145ef4d1254b42f9e9ed), [ModelShield 522973bd](https://github.com/Zykis1024/ModelShield-CPP/commit/522973bdb3e42ef750916d45b485f87f3bfecc5c) |
| 22 | Paired encrypted load measurements and streaming verification | [ModelShield 806ed0a3](https://github.com/Zykis1024/ModelShield-CPP/commit/806ed0a30422ec342e160fe96921c34dab7d1bde) |
| 23 | Linux sealed memory backing | [ModelShield 3781772c](https://github.com/Zykis1024/ModelShield-CPP/commit/3781772c7cc41bb2d051bbe5149365282e76d252) |
| 24 | Relocatable SDK and trust admission bindings | [ModelShield 53d35a55](https://github.com/Zykis1024/ModelShield-CPP/commit/53d35a5559889bc2c74ee225874f568cdbce89a9) |
| 25 | KV, prefill and decode profiling | [ModelShield 05c62e14](https://github.com/Zykis1024/ModelShield-CPP/commit/05c62e14cd2aeec2cca4cbe0a4873e781659ebab) |
| 26 | Bounded inference queue and grant rechecks | [ModelShield 8538a68a](https://github.com/Zykis1024/ModelShield-CPP/commit/8538a68adb1d1bbceb28bb811d79422a44086550) |
| 27 | ELF layout checks on Linux | [BinaryGuard 821f34ff](https://github.com/Zykis1024/BinaryGuard/commit/821f34fffb40627caea60b2988b63d35edcbfd2a) |
| 28 | Aggregate ELF read budget | [BinaryGuard 3f22ed46](https://github.com/Zykis1024/BinaryGuard/commit/3f22ed46530d3a7de62ebd959850885bf01c0f0e) |
| 29 | Read-only LLVM analysis | [BinaryGuard 32197237](https://github.com/Zykis1024/BinaryGuard/commit/32197237e6188a245c7284b31a24ee13d2d74745) |
| 30 | Bilingual synthetic holdout | [Gateway 1ce9bfca](https://github.com/Zykis1024/SecureLLM-Infra-Lab/commit/1ce9bfca70faec44ec7d9bfeb564dc2be5a25bbb) |
| 31 | Shared quotas across four replicas | [Gateway f3f122d1](https://github.com/Zykis1024/SecureLLM-Infra-Lab/commit/f3f122d1e077f1af7402e911145875d1d32e3bcd) |
| 32 | Deployment, BinaryGuard and request evidence with the corrected gateway inventory | [ModelShield 01f06266](https://github.com/Zykis1024/ModelShield-CPP/commit/01f0626611b290e942353b1344ae363b5d7fb105) |
| 33 | Recovery witness rehearsal | [ModelShield be740e89](https://github.com/Zykis1024/ModelShield-CPP/commit/be740e895380e2ad41fa658724aa7be1a23e0be9) |
| 34 | Software TPM rehearsal | [ModelShield 79be1ccc](https://github.com/Zykis1024/ModelShield-CPP/commit/79be1ccc8050d9f7813272e957616ae6ed9a4a35) |
| 35 | Bounded recovery model and failing control | [ModelShield 0e46f5be](https://github.com/Zykis1024/ModelShield-CPP/commit/0e46f5be87ae2a09f7e9c8cc8e3691e098566639) |
| 36 | Cross-run SBOM and OpenVEX review | [ModelShield b7277ce0](https://github.com/Zykis1024/ModelShield-CPP/commit/b7277ce0d27f23d44f5b5402bfea4f6d2789836a) |
| 37 | Managed queue endurance and fault recovery | [ModelShield 10d57c2b](https://github.com/Zykis1024/ModelShield-CPP/commit/10d57c2b653d2914ee90aa5885711a9949c4b9e6) |
| 38 | Same-artifact comparison and acceptance | [Implementation](../tools/candidate_comparison.py) |

The holdout measures synthetic cases. The four-replica test uses a mock
provider. The recovery witness used two processes on one host and the TPM
was emulated. The [model checker](../formal/README.md) covers a finite state
space. The [queue experiment](queue-soak.md) covers a measured interval.
These tests do not certify production deployments or hardware isolation.
