"""One disposable software TPM. No host TPM, no real credentials."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integration/modelshield"))
from attested_release import AttestedRelease, Refused
from checkpoint import EMPTY, Journal, private
from recovery_vault import RecoveryVault


def exercise(root):
    def tool(name, *args):
        subprocess.run(["tpm2_" + name, *args], cwd=root, env=env, check=True,
                       timeout=10, stdout=subprocess.DEVNULL)

    env = dict(os.environ, TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=2321")
    tool("createek", "-G", "rsa", "-c", "ek.ctx")
    tool("flushcontext", "-t")
    tool("createak", "-C", "ek.ctx", "-c", "ak.ctx", "-G", "rsa", "-g", "sha256",
         "-s", "rsassa", "-u", "ak.pem", "-f", "pem")
    tool("flushcontext", "-t")
    public = (root / "ak.pem").read_bytes()
    event = hashlib.sha256(b"rehearsal-image-v1").digest()
    expected = hashlib.sha256(bytes(32) + event).digest()
    tool("pcrextend", "16:sha256=" + event.hex())
    captured = []

    def quote(nonce):
        tool("quote", "-c", "ak.ctx", "-l", "sha256:16", "-g", "sha256",
             "-q", nonce, "-m", "quote.bin", "-s", "signature.bin")
        tool("flushcontext", "-t")
        pair = tuple((root / name).read_bytes() for name in ("quote.bin", "signature.bin"))
        captured.append(pair)
        return pair

    journal = Journal(root, "lab", create=True)
    digest = journal.write(dict(seq=1, parent=EMPTY))
    vault = RecoveryVault(root / "witness-copy", "lab", create=True)
    def confirmed(*args):
        return args == (1, digest, 7)
    vault.archive(journal, digest, 7, confirm=confirmed)
    releases = []

    def release(*identity):
        if identity != ("lab", digest, 7):
            raise Refused
        releases.append(identity)
        return private(journal.anchor / "wrapping.key")

    verifier = AttestedRelease(public, expected, quote, release)
    vault.restore(root / "replacement", verifier, confirm=confirmed)
    if Journal(root / "replacement", "lab").load(digest, 7)["seq"] != 1:
        raise RuntimeError("restore failed")

    def denied(callback):
        try:
            callback("lab", digest, 7)
        except Refused:
            return
        raise RuntimeError("unexpected key grant")

    denied(AttestedRelease(public, expected, lambda _: captured[0], release))
    denied(AttestedRelease(public, expected, quote, release, clock=iter([1, 12]).__next__))
    denied(AttestedRelease(public, expected, lambda n: (quote(n)[0], b"invalid"), release))
    tool("pcrextend", "16:sha256=" + event.hex())
    denied(verifier)
    if len(releases) != 1:
        raise RuntimeError("custody isolation failed")
    print("software TPM recovery passed with one release and four refusals")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        with subprocess.Popen(["swtpm", "socket", "--tpm2", "--tpmstate", "dir=" + tmp,
                               "--ctrl", "type=tcp,port=2322,bindaddr=127.0.0.1",
                               "--server", "type=tcp,port=2321,bindaddr=127.0.0.1",
                               "--flags", "not-need-init,startup-clear"]) as emulator:
            try:
                time.sleep(0.4)
                if emulator.poll() is not None:
                    raise RuntimeError("emulator unavailable")
                exercise(Path(tmp))
            finally:
                emulator.terminate()
