"""Exercise encrypted delivery with temporary synthetic data and keys."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile


def demo(cli, root):
    def call(*args, expect=None):
        proc = subprocess.run([cli, *args], capture_output=True, timeout=15,
                              stdin=subprocess.DEVNULL)
        if expect is None:
            if proc.returncode != 0 or proc.stderr:
                raise RuntimeError(f"{args[0]} failed: {proc.stderr.decode().strip()}")
            return json.loads(proc.stdout)
        if (proc.returncode != 1 or proc.stdout or
                proc.stderr != f"modelshield: {expect}\n".encode()):
            raise RuntimeError(f"{args[0]} did not reject with {expect}")

    publisher = root / "publisher"
    key = root / "release.key"
    wrong = root / "other.key"
    public = publisher / "publisher.pub.pem"
    private = publisher / "publisher.pem"
    source = root / "input"
    pkg = root / "demo.mspkg"
    output = root / "restored"
    rejected = root / "rejected"
    source.write_bytes(bytes(range(256)) * 512 + b"end")
    call("keygen", publisher)
    call("data-keygen", key)
    call("data-keygen", wrong)
    manifest = call("pack-sealed", source, pkg, "demo", "v1", private, key)
    private.unlink()
    print(f"PACK    {manifest['plaintext_bytes']} bytes -> {manifest['bytes']} encrypted bytes")
    if call("verify-sealed", pkg, public, key, "demo", "v1") != manifest:
        raise RuntimeError("unexpected release metadata")
    print("VERIFY  publisher, demo/v1 and all encrypted blocks verified")
    call("extract-sealed", pkg, rejected, public, wrong, expect="authentication_failed")
    if rejected.exists():
        raise RuntimeError("unexpected output for wrong key")
    print("REJECT  wrong data key, no output")
    call("extract-sealed", pkg, output, public, key, "demo", "v1")
    if output.read_bytes() != source.read_bytes():
        raise RuntimeError("round trip mismatch")
    print("RESTORE output matches input byte for byte")
    payload = pkg / "weights.bin"
    content = payload.read_bytes()
    payload.write_bytes(content[:-1] + bytes([content[-1] ^ 1]))
    call("extract-sealed", pkg, rejected, public, key, expect="authentication_failed")
    if rejected.exists() or list(root.glob(".modelshield-*")):
        raise RuntimeError("unexpected residue after rejection")
    print("REJECT  damaged last block, no output")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, default=Path("build/debug/modelshield-cli"))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="modelshield-sealed-") as folder:
        demo(args.cli.resolve(strict=True), Path(folder))
