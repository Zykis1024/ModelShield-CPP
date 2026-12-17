"""Fetch only pinned public inputs, or verify existing inputs offline."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
LOCK = json.loads((ROOT / "inference/lock.json").read_text())
MODEL = ROOT / "models" / LOCK["model"]["filename"]
ARCHIVE = ROOT / "build/downloads/llama.tar.gz"


def validate(path, spec):
    if path.is_symlink() or not path.is_file() or path.stat().st_size != spec["bytes"]:
        raise ValueError(f"missing or wrong file size: {path.name}")
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for data in iter(lambda: handle.read(1 << 20), b""):
            digest.update(data)
    if digest.hexdigest() != spec["sha256"]:
        raise ValueError(f"SHA-256 mismatch: {path.name}")


def prepare(path, spec, url, check):
    if not check and not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
            partial = Path(tmp) / "download"
            subprocess.run(["curl", "-q", "-fsSL", "--proto", "=https", "--proto-redir", "=https",
                            "--retry", "3", "--retry-all-errors", "--connect-timeout", "25",
                            "--max-time", "1200", "--max-filesize", str(spec["bytes"]),
                            "--output", str(partial), url], check=True)
            validate(partial, spec)
            os.link(partial, path)  # Never replace an existing dependency or model.
    validate(path, spec)
    print(f"OK {spec['sha256']}  {path.name}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", action="store_true", help="also prepare Qwen weights")
    parser.add_argument("--check", action="store_true", help="offline, verify only")
    args = parser.parse_args()
    dep = LOCK["llama_cpp"]
    prepare(ARCHIVE, dep, f"https://codeload.github.com/{dep['repository']}/tar.gz/{dep['revision']}",
            args.check)
    if args.model:
        spec = LOCK["model"]
        prepare(MODEL, spec, f"https://huggingface.co/{spec['repository']}/resolve/{spec['revision']}/"
                f"{spec['filename']}", args.check)
