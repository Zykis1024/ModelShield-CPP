# Publisher trust and rollback protection · 发布者信任与防回滚

[English guide](guide.md) · [中文命令参考](commands.zh-CN.md) · [SDK](../include/modelshield/trust.hpp) · [Tests](../tests/trust.py)

A version pin alone cannot distinguish two builds called `demo/v1`. With managed loading, both packages carry a signed sequence. After accepting sequence 7, the loader refuses sequence 2 even if the operator supplies its original public key and the correct version label.

## Try it without a model

```sh
cmake --preset debug
cmake --build --preset debug --parallel 2
python3 -I examples/trust_demo.py --cli build/debug/modelshield-cli
ctest --preset debug -R '^trust[.]'
```

The [demo](../examples/trust_demo.py) uses disposable signing, recovery and data keys. It admits a release, rotates the signing key, refuses a replay, consumes one recovery permit, refuses its reuse and revokes the first key. The `admit` command executes the same verification and persistent state transition as the SDK. It discards the verified plaintext without running an engine. **It changes deployment state.** Use a separate test store for rehearsals.

## Provision and rotate

The store is a directory outside the package. Each deployment and model needs a separate store. Pin its path and all trusted parent directories in deployment configuration. Supply a fresh path to `trust-init` exactly once. Provision a minimum sequence from a trusted release inventory, especially when migrating from v1. An empty or missing state is never initialized by loading.

```sh
# Publisher machine. Use a new sequence even when repacking the same model.
cli=build/debug/modelshield-cli
"$cli" pack-release model.gguf release7 demo v1 signer.pem data.key lab 7

# Deployment host. These are two different public keys.
"$cli" trust-init state demo lab signer.pub.pem recovery.pub.pem 7
"$cli" trust-status state
mkdir -m 700 scratch
"$cli" admit release7 signer.pub.pem data.key scratch demo v1 state

# Enroll a successor, deploy its higher sequence and then retire the old key.
"$cli" trust-add state lab successor.pub.pem
"$cli" admit release8 successor.pub.pem data.key scratch demo v1 state
"$cli" trust-revoke state "$OLD_KEY_ID"
```

Read `OLD_KEY_ID` from the first status response and independently check it against the original public key. Enrollment binds one fingerprint to one publisher. A revoked fingerprint cannot be re-enrolled under another name. A store supports 128 distinct fingerprints including tombstones. The recovery key cannot serve as a publisher in that store. Revoking every signing key blocks further admission until an administrator enrolls a new one.

## Load a managed package

Set `LoadPolicy::trust_store` alongside the existing verification PEM, data key, scratch directory, expected ID and version. The signed key ID must match the public key that actually verified the manifest. Store lookup authorizes that key for the claimed publisher. No path is derived from package data.

```cpp
modelshield::LoadPolicy policy{"successor.pub.pem", "data.key", "scratch", {"demo", "v1"}};
policy.trust_store = "state";
modelshield::LoadReport report;
modelshield::SecureModel model("release8", policy, &report);
```

With the [inference build](guide.md#run-a-local-model), the same options work at service startup.

```sh
build/inference/modelshield-infer release8 --loader sealed --trust-store state \
  --public-key successor.pub.pem --data-key data.key --scratch scratch \
  --model-id demo --model-version v1 --prompt 'Two plus two is' --max-tokens 4

build/inference/modelshield-server release8 --trust-store state \
  --public-key successor.pub.pem --data-key data.key --scratch scratch \
  --model-id demo --model-version v1 --port 8080
```

| Candidate | Admission outcome |
| --- | --- |
| v1 with a configured store, or v2 without a store | `publication_required` or `trust_required` |
| Unregistered, revoked or incorrectly attributed key | `key_unknown`, `key_revoked` or `publisher_mismatch` |
| Sequence below the configured minimum | `below_minimum`, including recovery |
| Higher sequence | Persist the sequence and signed manifest digest after complete verification |
| Current sequence | Allow only the exact manifest. A second build returns `sequence_conflict` |
| Lower sequence at or above the minimum | `rollback_denied` unless an exact one-use permit is supplied |

The historical `pack-sealed` and unconfigured v1 path remain available. `verify-sealed` and `extract-sealed` perform cryptographic checks only. They do not read revocations, move the floor or authorize inference. A caller that can switch to raw loading or change the trusted policy is outside this enforcement boundary.

## One-use recovery

1. On the deployment host obtain `state_sha256` from `trust-status`. Get the target manifest SHA-256 from a trusted release record and cross-check with `modelshield-cli info release7/manifest.json`. Review the deployment identity, source and target releases and incident ticket.
2. On the offline recovery host, sign those two digests with an independent Ed25519 key. Deliver the permit privately to the intended deployment.
3. Supply the file once via `LoadPolicy::recovery_file` or `--recovery-file`. Read the corresponding source, target, revision and ticket from `trust-status`. Remove the option for normal starts. Persist receipts externally if a longer history is needed.

```sh
# Offline recovery host
umask 077
"$cli" sign-recovery recovery.pem "$STATE_SHA256" "$TARGET_SHA256" INC-42 > recovery.permit

# Deployment host, using the still-authorized target signing key
build/inference/modelshield-infer release7 --loader sealed --trust-store state \
  --recovery-file recovery.permit --public-key signer.pub.pem --data-key data.key \
  --scratch scratch --model-id demo --model-version v1 --prompt 'Two plus two is'
```

Recovery requires a still-enrolled, unrevoked signer. For example, recovering release 7 must precede revocation of its signing key in the rotation example. It cannot override the configured minimum, an exact version or payload pin, or a same-sequence conflict. It leaves the high-water mark intact. Each permit covers the exact store snapshot, including a random deployment identifier and a revision. Enrollment, revocation, advancement, successful recovery or `trust-cancel STORE` invalidates all outstanding permits. An exact normal restart leaves the snapshot unchanged. There is no wall-clock expiration. The last 16 recovery receipts are stored with the snapshot.

## Format and commit boundary

- [Sealed v2](../src/manifest.cpp) keeps the three-file v1 layout. Immediately after `plaintext_bytes` the canonical manifest adds `publisher` (ASCII label), `sequence` (positive unsigned 64-bit decimal) and `key_id` (lowercase SHA-256 of 32 raw Ed25519 public key bytes). Keep integers exact when consuming JSON. The signature covers the original manifest bytes. Each encrypted block uses [associated data](../src/sealed_stream.cpp) consisting of LF-terminated lines for `modelshield-sealed/v2`, publisher, key ID, sequence, model ID, version and plaintext size.
- [Admission](../src/package.cpp) checks authorization before creating scratch space. After authenticating the final block, EOF, digest and scratch size, it acquires the lock again and re-evaluates the current snapshot. Stream I/O runs outside the lock. The second decision orders concurrent admissions. Rejected packages never reach the engine. A committed admission stays committed if the engine later rejects the GGUF or the process stops. A recovery permit may therefore be spent before readiness.
- [Storage](../src/trust.cpp) requires a local POSIX filesystem, an owner-only 0700 store and a 0600 regular snapshot. Cooperating writers lock the directory inode with `flock`, sync a new file, replace the snapshot with `renameat` and sync the directory. A partial pending file is ignored and replaced on the next write. A failed directory sync after rename leaves the outcome uncertain. Inspect state before retrying. Never delete or recreate a damaged store to make a load succeed.
- The snapshot checksum detects accidental corruption. The trusted host must protect the directory, keys, policy and backups. A privileged writer or full disk rollback can restore old state. Independent replicas have independent floors. This implementation has no distributed consensus or hardware monotonic counter. Revocation takes effect on subsequent admissions. Drain or restart resident workers to remove a running model.

## 中文操作要点

同一个版本名可以对应多次构建。每次重新打包都要递增发布序号。首次初始化时从可信发布记录指定最低序号。新密钥先登记、再部署，确认服务就绪后才撤销旧密钥。查看状态时，`minimum` 是不可通过授权突破的下限，`highest` 是已接受的最高序号。正常重启必须匹配该序号对应的完整清单。

紧急回退需要独立的恢复私钥签署当前状态摘要、目标清单摘要和工单号。授权只允许一次加载，不降低最高序号。使用 `trust-cancel` 可使未使用的授权全部失效。状态目录要放在模型包之外并持久化。不要将私钥、状态快照或授权文件提交到 Git。服务启动后不会按请求重读信任库，撤销密钥后应主动下线受影响的进程。

## Local measurements

[Six paired rounds](../experiments/trust/qwen.json) on macOS ARM64 used the pinned Qwen2.5-0.5B Q4_K_M model. Each path started a fresh process. The order rotated each round. All 18 runs generated the same output. The comparison uses v1 and v2 in the same build. It excludes package creation, provisioning and pre-admission for the restart case.

| Median | v1 sealed | v2 advance | v2 restart |
| --- | ---: | ---: | ---: |
| Load through engine creation (ms) | 1830.654 | 1823.382 | 1823.264 |
| Verify and decrypt (ms) | 1618.715 | 1615.558 | 1619.737 |
| Peak RSS at readiness (MiB) | 521.664 | 521.641 | 521.649 |
| Persistent snapshot (bytes) | 0 | 364 | 364 |

All three paths used one unlinked 491,400,032-byte plaintext file. A state update temporarily holds a second snapshot. The sample has one signing key and no recovery receipts. Page cache and scheduling were uncontrolled. These measurements do not establish a speedup. Run [the benchmark](../benchmarks/trust.py) after preparing the pinned model and building the inference targets.

```sh
python3 -I benchmarks/trust.py --build build/inference --rounds 6
```

For conditional promotion and read-only replica snapshots see [Trusted rolling upgrades](rolling-upgrades.md).
