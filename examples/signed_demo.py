"""Run a local, throwaway release and delivery exercise with synthetic weights."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile


def demo(cli, root):
    def run(*args, expect=None):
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
    trusted = root / "trusted.pem"
    source = root / "input"
    plain = root / "plain.mspkg"
    signed = root / "signed.mspkg"
    output = root / "output"
    source.write_bytes(bytes(range(256)) * 257 + b"demo")
    run("keygen", publisher)
    shutil.copyfile(publisher / "publisher.pub.pem", trusted)
    run("pack-plain", source, plain, "demo", "v1")
    manifest = run("pack-signed", source, signed, "demo", "v1", publisher / "publisher.pem")

    # Simulate a runtime with only the pinned public key.
    (publisher / "publisher.pem").unlink()
    if run("verify", signed, trusted, "demo", "v1") != manifest:
        raise RuntimeError("unexpected metadata")
    run("extract-signed", signed, output, trusted, "demo", "v1")
    if output.read_bytes() != source.read_bytes():
        raise RuntimeError("round trip failed")
    print(f"OK      signed release demo/v1, {manifest['bytes']} bytes restored")
    run("verify", signed, trusted, "demo", "v2", expect="release_mismatch")
    print("REJECT  wrong release (release_mismatch)")

    for pkg in plain, signed:
        path = pkg / "manifest.json"
        metadata = json.loads(path.read_bytes())
        replacement = source.read_bytes()[::-1]
        (pkg / "weights.bin").write_bytes(replacement)
        metadata["sha256"] = hashlib.sha256(replacement).hexdigest()
        path.write_text(json.dumps(metadata, separators=(",", ":")) + "\n", encoding="ascii")
    run("inspect", plain)
    print("ACCEPT  rewritten unsigned package (checksum only)")
    rejected = root / "rejected"
    run("extract-signed", signed, rejected, trusted, "demo", "v1", expect="signature_invalid")
    if rejected.exists() or list(root.glob(".modelshield-*")):
        raise RuntimeError("unexpected output after rejection")
    print("REJECT  rewritten signed package (signature_invalid), no output")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, default=Path("build/debug/modelshield-cli"))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="modelshield-demo-") as folder:
        demo(args.cli.resolve(strict=True), Path(folder))
