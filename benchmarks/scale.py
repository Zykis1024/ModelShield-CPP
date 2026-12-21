"""Offline CPU scale experiment. Downloading pinned inputs requires explicit opt-in."""
import argparse
import hashlib
import json
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "benchmarks"), str(ROOT / "tools")]
from prepare_inference import prepare
from secure_inference import invoke, trial

LOCK = json.loads((ROOT / "benchmarks/scale-lock.json").read_text())
MIB = 1 << 20


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def inputs(spec, fetch):
    paths = []
    for part in spec.get("parts", [spec]):
        name = part["filename"]
        url = "https://huggingface.co/{repository}/resolve/{revision}/".format(**spec) + name
        path = ROOT / "models" / name
        prepare(path, part, url, not fetch)
        paths.append(path)
    return paths


def measure(name, paths, work, build, merger, cap):
    source = paths[0]
    size = sum(p.stat().st_size for p in paths)
    # Budget for a merged input, a sealed package, ephemeral plaintext and overhead.
    require(shutil.disk_usage(work).free > size * (3 if len(paths) > 1 else 2) + 512*MIB,
            "insufficient workspace")
    if len(paths) > 1:
        source = work / "merged.gguf"
        subprocess.run([merger, "--merge", paths[0], source], timeout=240, check=True, capture_output=True)
    size = source.stat().st_size
    limit = (size + MIB - 1) // MIB
    require(1 < limit <= cap, "model budget exceeded")
    with source.open("rb") as stream:
        checksum = hashlib.file_digest(stream, "sha256").hexdigest()
    require(size == LOCK[name]["bytes"] and checksum == LOCK[name]["sha256"], "merged model drift")
    cli, engine = build / "modelshield-cli", build / "modelshield-infer"
    keys, key, scratch, pkg = (work / k for k in ("keys", "data.key", "scratch", "sealed"))
    scratch.mkdir(mode=0o700)
    invoke(cli, "keygen", keys)
    invoke(cli, "data-keygen", key)
    private = keys / "publisher.pem"
    start = time.monotonic()
    manifest = json.loads(invoke(cli, "pack-sealed", source, pkg, "demo", "v1", private, key))
    packing = time.monotonic() - start
    private.unlink()
    args = ["--public-key", keys / "publisher.pub.pem", "--data-key", key, "--model-id", "demo",
            "--model-version", "v1", "--scratch", scratch, "--scratch-reserve-mib", "256",
            "--payload-sha256", manifest["sha256"]]
    denied = subprocess.run([engine, pkg, "--loader", "sealed", *args, "--max-mib", str(limit-1),
                             "--prompt", "budget"], capture_output=True, timeout=30)
    require(denied.returncode == 1 and not denied.stdout and denied.stderr.strip() == b"plaintext_limit"
            and not list(scratch.iterdir()), "lower budget did not fail closed")
    runs = {"handle": [], "sealed": []}
    answers = set()
    for mode in ("handle", "sealed", "sealed", "handle"):
        sealed = mode == "sealed"
        row, output = trial(engine, pkg if sealed else source, mode,
                            [*args, "--max-mib", str(limit)] if sealed else [], 2)
        require(not list(scratch.iterdir()), "scratch residue")
        answers.add(output)
        runs[mode].append(row)
    require(len(answers) == 1, "answer mismatch")
    return dict(model=name, plaintext_bytes=size, gguf_sha256=checksum, cap_mib=limit,
                rejection="plaintext_limit", pack_ms=round(1000*packing, 2),
                sealed_bytes=(pkg / "weights.bin").stat().st_size, answer_sha256=answers.pop(),
                runs=runs, os=platform.system(), arch=platform.machine())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model", choices=LOCK)
    parser.add_argument("output", type=Path)
    parser.add_argument("--fetch", action="store_true")
    parser.add_argument("--max-mib", type=int, default=1024)
    parser.add_argument("--merger", type=Path, default=ROOT / "build/merge/bin/llama-gguf-split")
    args = parser.parse_args()
    spec = LOCK[args.model]
    require(0 < args.max_mib <= 65536 and
            sum(p["bytes"] for p in spec.get("parts", [spec])) <= args.max_mib*MIB,
            "explicit model budget required")
    with tempfile.TemporaryDirectory() as tmp:
        sample = measure(args.model, inputs(spec, args.fetch), Path(tmp),
                         ROOT / "build/inference", args.merger, args.max_mib)
    with args.output.open("x") as report:
        print(json.dumps(sample, indent=2, allow_nan=False), file=report)
