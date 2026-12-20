"""CPU context profile with balanced order and independent KV accounting."""
import argparse
import hashlib
import json
import math
from pathlib import Path
import platform
from statistics import median
import subprocess

ROOT = Path(__file__).resolve().parents[1]
LOCK = json.loads((ROOT / "inference/lock.json").read_text())
CASES = {"base": (4, 512, 512), "serial": (1, 512, 512),
         "chunked": (4, 32, 512), "large_ctx": (4, 512, 4096)}
PROMPTS = ["Write one paragraph about how rain forms.",
           "Read the observations." + " Rain fell." * 72 + " Explain how rain forms in detail."]
TIMES = ["context_ms", "prefill_ms", "first_token_ms", "tokens_per_second", "peak_rss_mib"]


def measure(binary):
    model = ROOT / "models" / LOCK["model"]["filename"]
    digest = hashlib.sha256()
    with model.open("rb") as f:
        for data in iter(lambda: f.read(1 << 20), b""):
            digest.update(data)
    if digest.hexdigest() != LOCK["model"]["sha256"]:
        raise ValueError("model identity")
    samples = []
    names = list(CASES)
    for i in range(4):
        for name in names[i:] + names[:i]:
            t, b, c = CASES[name]
            command = [binary, model, "--loader", "handle", "--ctx", str(c), "--batch", str(b),
                       "--threads", str(t), "--repeat", "2", "--max-tokens", "16"]
            for prompt in PROMPTS:
                command.extend(["--prompt", prompt])
            output = subprocess.check_output(command, timeout=120, text=True)
            info, *rows = map(json.loads, output.splitlines())
            if (info["revision"] != LOCK["llama_cpp"]["revision"] or len(rows) != 4
                    or (info["threads"], info["batch"], info["ctx"]) != (t, b, c)):
                raise ValueError("configuration")
            for j, row in enumerate(rows[2:]):
                if not row["text"] or row["text"] != rows[j]["text"]:
                    raise ValueError("warmup mismatch")
                row["output_hash"] = hashlib.sha256(row.pop("text").encode()).hexdigest()
                samples.append(dict(case=name, round=i, prompt=j, **row))
    return dict(machine=platform.machine(), os=platform.system(), model=digest.hexdigest(),
                revision=LOCK["llama_cpp"]["revision"], samples=samples)


def summarize(report):
    if (report["model"] != LOCK["model"]["sha256"] or
            report["revision"] != LOCK["llama_cpp"]["revision"]):
        raise ValueError("identity")
    rows = report["samples"]
    expected = [(n, i, p) for i in range(4) for n in list(CASES)[i:] + list(CASES)[:i] for p in (0, 1)]
    if [(r["case"], r["round"], r["prompt"]) for r in rows] != expected:
        raise ValueError("incomplete or out of order")
    for r in rows:
        _, b, c = CASES[r["case"]]
        n = r["prompt_tokens"]
        if (r["initial_kv_position"] != -1 or r["generated_tokens"] != 16 or
                r["finish_reason"] != "length" or r["decode_calls"] != 15 or
                r["final_kv_position"] != n + 14 or r["prefill_calls"] != math.ceil(n / b)
                or r["batch_capacity"] != b or r["ctx_capacity"] < c or
                not 0 < r["microbatch_capacity"] <= b or not 0 < n <= c - 16 or
                not all(math.isfinite(r[k]) and r[k] > 0 for k in TIMES) or
                not r["prefill_ms"] <= r["first_token_ms"] <= r["total_ms"] or
                not math.isclose(r["decode_ms"] * r["tokens_per_second"], 15000, rel_tol=1e-4)):
            raise ValueError("context accounting")
    stats = {}
    for j in (0, 1):
        group = [r for r in rows if r["prompt"] == j]
        if len({(r["prompt_tokens"], r["output_hash"]) for r in group}) != 1:
            raise ValueError("tokenization or output changed")
        for case in CASES:
            part = [r for r in group if r["case"] == case]
            stats[f"{j}-{case}"] = [round(median(r[k] for r in part), 2) for k in TIMES]
    return stats


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("report", type=Path)
    parser.add_argument("--measure", type=Path)
    args = parser.parse_args()
    report = measure(args.measure) if args.measure else json.loads(args.report.read_text())
    print(json.dumps(summarize(report), indent=1))
    if args.measure:
        args.report.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n")
