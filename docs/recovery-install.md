# Cold install fence

Run `python3 -I tests/issuer_recovery.py` and
`python3 -I tests/replacement_nodes.py` with cryptography installed.
The second command accepts `--image IMAGE` for a trusted Linux image
with Python 3.11+ and cryptography. The container run mounts only the
three source directories read-only. Each worker has an independent
temporary filesystem and no network. The parent is a trusted synthetic
custodian. Only the replacement receives the key after the origin exits.
The witness receives encrypted state and metadata. Never invoke individual
worker modes from a terminal, as the private pipe carries test key material.

The directory rename now installs an inactive journal. After syncing its
parent, the installer repeats the quorum transaction with the original
sequence, digest and revision under the same authority. Only success
permits clearing the pending marker and syncing the installed directory.
A failed fence or interrupted install leaves a quarantined directory.
Retain it privately for investigation and retry into a fresh destination.
Never clear the marker by hand. Each controller step still validates the
current log and lease before acting. Filesystem publication and consensus
remain separate operations.

The current bounded model splits Install from FinishRestore. With the
existing bounds TLC generated 122,346 states with 25,387 distinct states.
Removing the final check allowed an intervening election or change of
head and the negative control violated Fresh. Local tests cover process
exit and a refused transaction after rename. The isolated handoff models
the quorum callback and offline transport. It does not simulate independent
physical sites, hardware key custody or asynchronous network consensus.
