# Cold recovery with a separate witness

This is an opt-in single-host rehearsal. The issuer directory, witness
directory, replacement host directory and offline wrapping key stand in
for distinct trust domains. The test uses processes with a common local
filesystem. It does not demonstrate network isolation or physical separation.

Provision a fresh 0700 directory with `RecoveryVault(root, controller.scope,
create=True)` and pass the same vault to each Controller at startup. Use a
trusted private parent for every path. Start at sequence one. The controller
reconciles the confirmed head before allowing another transition. The vault
stores ciphertext by SHA-256 and a durable head in that order. An existing
head accepts the exact same tuple or the next authenticated child at a newer
revision. Crash before head publication can leave an unreferenced ciphertext.
There is no automatic cleanup or witness reseeding.

Stop and fence the old host before recovery. The replacement needs a new,
absent destination and a separately provisioned key provider. Invoke
`vault.restore(destination, release_key, confirm=confirm_log)`. The confirmer
must check the exact sequence, digest and revision against the active external
quorum and authority. The key provider must authorize scope, digest and revision
independently. Recovery checks quorum before key access and again after
authentication, then atomically renames a staged journal into place under
the witness lock. A failed final directory sync can leave a published journal.
Inspect it before retrying. No service starts automatically.

Run `python3 -I tests/issuer_recovery.py` with cryptography installed.
Tests include missing original storage, two competing recovery processes,
scope mismatch, stale witness, loss of quorum during recovery, wrong key
and corrupted ciphertext. A malicious witness plus rolled-back quorum,
compromised wrapping key or live old host exceeds this model. The journal
covers issuer metadata. PKI, runtime mounts and control cluster provisioning
remain external.
