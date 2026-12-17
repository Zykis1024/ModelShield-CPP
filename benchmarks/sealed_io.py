"""Compare per-process RSS and wall time using synthetic files. Print JSON to stdout."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import tempfile
import time


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for part in iter(lambda: f.read(65536), b""):
            digest.update(part)
    return digest.hexdigest()


def measure(cli, *args):
    mac = platform.system() == "Darwin"
    timer = ["/usr/bin/time", "-l" if mac else "-v"]
    start = time.perf_counter()
    result = subprocess.run([*timer, cli, *args], check=True, text=True, capture_output=True,
                            env=dict(os.environ, LC_ALL="C"), timeout=120)
    elapsed = time.perf_counter() - start
    pattern = (r"(\d+)\s+maximum resident set size" if mac else
               r"Maximum resident set size \(kbytes\):\s*(\d+)")
    match = re.search(pattern, result.stderr)
    if not match:
        raise RuntimeError("Could not parse /usr/bin/time output")
    return json.loads(result.stdout), {
        "wall_ms": round(elapsed * 1000, 2),
        "rss_bytes": int(match[1]) * (1 if mac else 1024),
    }


def run(cli, root):
    keys, key = root / "keys", root / "data.key"
    for command, path in [("keygen", keys), ("data-keygen", key)]:
        subprocess.run([cli, command, path], check=True, capture_output=True, timeout=10)
    public, private = keys / "publisher.pub.pem", keys / "publisher.pem"
    records = []
    for length in [4096, 64 * 1024**2 + 3]:
        source = root / "input"
        block = bytes(range(256)) * 256
        with source.open("wb") as f:
            for _ in range(length // len(block)):
                f.write(block)
            f.write(block[:length % len(block)])
        original = sha256(source)
        for trial in range(1, 4):
            with tempfile.TemporaryDirectory(dir=root) as tmp:
                pkg, out = Path(tmp) / "demo.mspkg", Path(tmp) / "output"
                meta, pack = measure(cli, "pack-sealed", source, pkg, "demo", "v1", private, key)
                verified, verify = measure(cli, "verify-sealed", pkg, public, key, "demo", "v1")
                restored, extract = measure(cli, "extract-sealed", pkg, out, public, key, "demo", "v1")
                if (not meta == verified == restored or sha256(out) != original or
                        sha256(pkg / "weights.bin") != meta["sha256"]):
                    raise RuntimeError("digest or manifest mismatch")
                records.append(dict(trial=trial, plaintext_bytes=length, ciphertext_bytes=meta["bytes"],
                                    pack=pack, verify=verify, extract=extract, hashes_match=True))
    return dict(version=subprocess.check_output([cli, "version"], text=True).strip(),
                platform=platform.system(), arch=platform.machine(), records=records)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, default=Path("build/release/modelshield-cli"))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="modelshield-io-") as folder:
        print(json.dumps(run(args.cli.resolve(strict=True), Path(folder)), indent=2))
