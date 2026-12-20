"""Create an ephemeral sealed release, compare against raw handle loading, discard keys."""
import argparse
import hashlib
import json
import platform
from pathlib import Path
from statistics import median
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
LOCK = json.loads((ROOT / "inference/lock.json").read_text())
WEIGHTS = ROOT / "models" / LOCK["model"]["filename"]
PROMPT = "Write one paragraph about how rain forms."
METRICS = ("first_token_ms", "tokens_per_second", "total_ms")


def invoke(*args):
    return subprocess.check_output(args, text=True, timeout=240)


def trial(binary, source, loader, options, count):
    text = invoke(binary, source, "--loader", loader, *options, "--prompt", PROMPT,
                  "--repeat", str(count + 1), "--threads", "4", "--max-tokens", "16", "--ctx", "1024")
    info, *rows = map(json.loads, text.splitlines())
    if (info["event"] != "ready" or info["loader"] != loader or len(rows) != count + 1
            or info["revision"] != LOCK["llama_cpp"]["revision"]):
        raise RuntimeError("wrong configuration")
    if loader == "sealed" and (info["engine_calls"] != 1 or info["verify_decrypt_ms"] <= 0
                               or info["engine_ms"] <= 0):
        raise RuntimeError("invalid load report")
    for row in rows:
        if (row["initial_kv_position"] != -1 or row["finish_reason"] != "length" or
                row["generated_tokens"] != 16 or row["prompt_tokens"] != 16 or not row["text"]):
            raise RuntimeError("unexpected generation")
    outputs = {hashlib.sha256(r["text"].encode()).hexdigest() for r in rows}
    if len(outputs) != 1:
        raise RuntimeError("inconsistent responses")
    data = {k: round(info[k], 3) for k in ("load_ms", "verify_decrypt_ms", "engine_ms") if k in info}
    data["peak_rss_mib"] = round(max(row["peak_rss_mib"] for row in rows), 3)
    data["samples"] = [[round(row[k], 4) for k in METRICS] for row in rows[1:]]
    return data, outputs.pop()


def measure(build, probe, root, smoke):
    cli = build / "modelshield-cli"
    binary = build / "modelshield-infer"
    keys, key, scratch, pkg = [root / name for name in ("publisher", "data.key", "scratch", "demo.mspkg")]
    scratch.mkdir(mode=0o700)
    private = keys / "publisher.pem"
    public = keys / "publisher.pub.pem"
    invoke(cli, "keygen", keys)
    invoke(cli, "data-keygen", key)
    manifest = json.loads(invoke(cli, "pack-sealed", WEIGHTS, pkg, "demo", "v1", private, key))
    private.unlink()
    options = ["--public-key", public, "--data-key", key, "--scratch", scratch, "--model-id", "demo",
               "--model-version", "v1", "--payload-sha256", manifest["sha256"]]
    records = {"handle": [], "sealed": []}
    outputs = set()
    for i in range(1 if smoke else 6):
        for loader in (list(records) if i % 2 == 0 else list(reversed(records))):
            source, flags = (pkg, options) if loader == "sealed" else (WEIGHTS, [])
            row, digest = trial(binary, source, loader, flags, 1 if smoke else 5)
            records[loader].append(row)
            outputs.add(digest)
            if list(scratch.iterdir()):
                raise RuntimeError("unexpected temporary file")
    if sys.platform == "linux":
        memory = options.copy()
        index = memory.index("--scratch")
        memory[index:index + 2] = ["--scratch-mode", "memfd"]
        _, digest = trial(binary, pkg, "sealed", memory, 1)
        outputs.add(digest)
    if len(outputs) != 1:
        raise RuntimeError("protected and raw outputs differ")
    cycles = invoke(probe, "cycle" if smoke else "repeat", pkg, public, key, scratch).splitlines()
    if len(cycles) != (3 if smoke else 8) or any(line.split()[:3] != ["loaded", "1", "1"] for line in cycles):
        raise RuntimeError("repeated load failed")
    summary = {}
    for mode, rows in records.items():
        stats = {k: round(median(row[k] for row in rows), 3) for k in rows[0]
                 if k not in ("samples", "peak_rss_mib")}
        stats["peak_rss_mib"] = max(r["peak_rss_mib"] for r in rows)
        for index, k in enumerate(METRICS):
            stats[k] = round(median(s[index] for r in rows for s in r["samples"]), 4)
        summary[mode] = stats
    return {"version": invoke(cli, "version").strip(), "os": platform.system(), "arch": platform.machine(),
            "model_sha256": LOCK["model"]["sha256"], "llama_revision": LOCK["llama_cpp"]["revision"],
            "sealed_bytes": manifest["bytes"], "prompt": PROMPT, "threads": 4, "ctx": 1024,
            "prompt_tokens": 16, "generated_tokens": 16, "warmups_per_process": 1,
            "output_sha256": outputs.pop(), "summary": summary,
            "paired_load_delta_ms": round(median(s["load_ms"] - r["load_ms"]
                for s, r in zip(records["sealed"], records["handle"])), 3),
            "reloads": [{"descriptors": int(line.split()[3]), "peak_kib": int(line.split()[4]),
                         "resident_kib": int(line.split()[5])}
                        for line in cycles], "fields": METRICS, "trials": records}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--build", type=Path, default=ROOT / "build/inference")
    parser.add_argument("--probe", type=Path)
    args = parser.parse_args()
    invoke(sys.executable, "-I", ROOT / "tools/prepare_inference.py", "--model", "--check")
    with tempfile.TemporaryDirectory(prefix="modelshield-demo-") as folder:
        result = measure(args.build, args.probe or args.build / "inference/secure_sdk_tests",
                         Path(folder), args.smoke)
    print(json.dumps(result, indent=2, allow_nan=False))
