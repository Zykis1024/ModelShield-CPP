"""Demo verifier for one enrolled TPM attestation key and SHA-256 PCR 16."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time


class Refused(Exception):
    pass


class AttestedRelease:
    """A RecoveryVault key callback. Trust policy and key custody remain external."""

    def __init__(self, public, pcr, quote, custodian, *, clock=time.monotonic):
        if not 0 < len(public) <= 4096 or len(pcr) != 32 or not any(pcr):
            raise Refused
        self.public = bytes(public)
        self.pcr = bytes(pcr)
        self.quote = quote
        self.custodian = custodian
        self.clock = clock

    def __call__(self, scope, digest, revision):
        if (not isinstance(scope, str) or not 0 < len(scope) <= 256 or type(revision) is not int
                or revision <= 0 or not isinstance(digest, str) or len(digest) != 64
                or any(c not in "0123456789abcdef" for c in digest)):
            raise Refused
        target = json.dumps(["ms-recovery-v1", scope, digest, revision],
                            separators=(",", ":")).encode()
        challenge = hashlib.sha256(os.urandom(32) + target).hexdigest()
        expires = self.clock() + 10
        try:
            message, signature = self.quote(challenge)
            if any(type(x) is not bytes or not 0 < len(x) <= 4096 for x in (message, signature)):
                raise Refused
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                for name, data in (("ak", self.public), ("expected", self.pcr),
                                   ("quote", message), ("signature", signature)):
                    (root / name).write_bytes(data)
                subprocess.run(["tpm2_checkquote", "-u", "ak", "-g", "sha256",
                                "-m", "quote", "-s", "signature", "-q", challenge,
                                "-l", "sha256:16", "-f", "expected"],
                               cwd=root, check=True, timeout=5, stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except (OSError, ValueError, TypeError, subprocess.SubprocessError):
            raise Refused from None
        if self.clock() >= expires:
            raise Refused
        return self.custodian(scope, digest, revision)
