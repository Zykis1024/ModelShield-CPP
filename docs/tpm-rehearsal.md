# Software TPM recovery exercise

Run `/usr/bin/python3 -I tests/tpm_rehearsal.py` on an isolated Ubuntu 24.04
runner with swtpm, tpm2-tools, libtss2-tcti-swtpm0 and python3-cryptography.
The test starts a disposable TPM 2.0 simulator on loopback ports 2321 and
2322. All tool commands that touch the TPM explicitly select the simulator.
No host device, production credentials or customer inputs are needed.

The fixture provisions a temporary attestation key and extends SHA-256 PCR
16 with a synthetic event. The verifier gets the enrolled public key and
expected PCR from the test harness. For each recovery it hashes 32 fresh
random bytes and a canonical scope, digest and revision tuple. It verifies
the quote, signature, challenge and expected PCR with
[tpm2_checkquote](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_checkquote.1/)
before the ten-second challenge expires. A separate custodian authorizes
the exact recovery tuple. The existing vault then checks the authority again
before publishing the replacement journal.

A successful restore must call the custodian once. Replay, an elapsed
deadline, a damaged signature and a second PCR extension must not reach
the custodian. Keys and nonce material are temporary. No real boot event,
manufacturer chain, remote transport or hardware-backed key confinement
is asserted. The local simulator and verifier share an administrative
boundary. This opt-in exercise leaves production admission unchanged.
