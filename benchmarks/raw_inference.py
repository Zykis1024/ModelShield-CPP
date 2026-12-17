"""Paired path/handle trials for the pinned raw GGUF. Run from any directory."""
import hashlib
import json
import math
import platform
from pathlib import Path
import statistics
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
LOCK = json.loads((ROOT / "inference/lock.json").read_text())
BIN = ROOT / "build/inference"
WEIGHTS = ROOT / "models" / LOCK["model"]["filename"]
PROMPT = "Write one paragraph about how rain forms."
TRIALS, WARM, SAMPLES = 5, 2, 6
FIELDS = ["template_ms", "tokenize_ms", "context_ms", "prefill_ms", "first_token_ms",
          "decode_ms", "tokens_per_second", "total_ms", "peak_rss_mib"]


def run(loader, threads, context):
    output = subprocess.check_output(
        [BIN / "modelshield-infer", WEIGHTS, "--loader", loader, "--threads", str(threads),
         "--ctx", str(context), "--max-tokens", "16", "--repeat", str(WARM + SAMPLES),
         "--prompt", PROMPT], text=True, timeout=180)
    info, *rows = map(json.loads, output.splitlines())
    if (info["event"] != "ready" or info["revision"] != LOCK["llama_cpp"]["revision"] or
            info["loader"] != loader or info["threads"] != threads or info["ctx"] != context or
            len(rows) != WARM + SAMPLES):
        raise RuntimeError("unexpected build or configuration")
    for i, row in enumerate(rows):
        if (row["event"] != "completion" or row["index"] != i or row["initial_kv_position"] != -1
                or row["finish_reason"] != "length" or row["generated_tokens"] != 16
                or not row["text"] or any(not math.isfinite(row[k]) or row[k] < 0 for k in FIELDS)):
            raise RuntimeError("invalid sample")
    digests = {hashlib.sha256(r["text"].encode()).hexdigest() for r in rows}
    if len(digests) != 1:
        raise RuntimeError("greedy output varied within process")
    return {"load_ms": round(info["load_ms"], 4), "prompt_tokens": rows[0]["prompt_tokens"],
            "output_sha256": digests.pop(),
            "samples": [[round(row[k], 5) for k in FIELDS] for row in rows[WARM:]]}


def summarize(records):
    results = {}
    for key in ["load_ms"] + FIELDS:
        values = ([r[key] for r in records] if key == "load_ms" else
                  [s[FIELDS.index(key)] for r in records for s in r["samples"]])
        results[key] = {"median": round(statistics.median(values), 4),
                        "p95": sorted(values)[math.ceil(0.95 * len(values)) - 1]}
    return results


def main():
    subprocess.run([sys.executable, "-I", ROOT / "tools/prepare_inference.py", "--check", "--model"],
                   stdout=sys.stderr, check=True)
    configurations = [("path", 4, 1024), ("handle", 4, 1024), ("handle", 1, 1024), ("handle", 4, 4096)]
    records = {c: [] for c in configurations}
    for trial in range(TRIALS):
        order = configurations if trial % 2 == 0 else configurations[::-1]
        for c in order:
            records[c].append(run(*c))
        print(f"trial {trial + 1}/{TRIALS}", file=sys.stderr)
    if len({x["output_sha256"] for c in configurations[:2] for x in records[c]}) != 1:
        raise RuntimeError("path and handle outputs differ")
    cpu = (subprocess.check_output(["sysctl", "-n", "machdep.cpu.brand_string"], text=True).strip()
           if platform.system() == "Darwin" else platform.processor())
    report = {"version": subprocess.check_output([BIN / "modelshield-cli", "version"], text=True).strip(),
              "os": platform.system(), "kernel": platform.release(), "arch": platform.machine(),
              "cpu": cpu, "lock": LOCK, "prompt": PROMPT, "max_tokens": 16, "sampler": "greedy",
              "warmup_per_process": WARM, "samples_per_process": SAMPLES, "fields": FIELDS,
              "groups": [{"loader": c[0], "threads": c[1], "ctx": c[2],
                          "summary": summarize(v), "trials": v} for c, v in records.items()]}
    print(json.dumps(report, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
