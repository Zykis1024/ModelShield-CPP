"""Alternate two builds against identical sealed bytes. No timing-based pass gate."""
import argparse
import hashlib
import json
import math
from pathlib import Path
import platform
from statistics import median
import sys
import tempfile
from time import perf_counter

sys.path.insert(0, str(Path(__file__).resolve().parent))
from phase7.collect import LOCK, ROOT, WEIGHTS, check, cli_run, command

LABELS = ("baseline", "candidate")
SIZES = (1 << 20, (32 << 20) + 1, 128 << 20)


def fingerprint(path):
    with path.open("rb") as file:
        digest = hashlib.sha256()
        while block := file.read(1 << 20):
            digest.update(block)
        return digest.hexdigest()


def order(index):
    return LABELS if index % 2 == 0 else LABELS[::-1]


def summary(data):
    rounds = data["rounds"]
    check(type(rounds) is int and 4 <= rounds <= 30 and rounds % 2 == 0, "invalid rounds")
    check(data["model"] == LOCK["model"]["sha256"], "model drift")
    result = {}
    for size in (*SIZES, LOCK["model"]["bytes"]):
        real = size == LOCK["model"]["bytes"]
        metrics = ("ready_ms", "stream_ms", "engine_ms", "peak_mib") if real else ("verify_ms",)
        rows = [r for r in data["samples"] if r["bytes"] == size]
        expected = [(i, label) for i in range(rounds) for label in order(i)]
        check([(r["round"], r["build"]) for r in rows] == expected, "paired order")
        if real:
            check(len({r["answer"] for r in rows}) == 1 and rows[0]["answer"], "answer drift")
        group = {}
        for metric in metrics:
            values = [r[metric] for r in rows]
            check(all(type(n) in (float, int) and math.isfinite(n) and n > 0 for n in values),
                  "invalid measurement")
            a, b = [[r[metric] for r in rows if r["build"] == label] for label in LABELS]
            group[metric] = dict(baseline=median(a), candidate=median(b),
                paired_change_pct=round(median(100 * (y / x - 1) for x, y in zip(a, b)), 3))
        result[str(size)] = group
    check(len(data["samples"]) == 2 * rounds * len(result), "unknown observation")
    return result


def collect(builds, rounds):
    command(sys.executable, "-I", ROOT / "tools/prepare_inference.py", "--model", "--check")
    samples = []
    data = dict(rounds=rounds, os=platform.system(), arch=platform.machine(),
                model=LOCK["model"]["sha256"], samples=samples,
                binaries={label: {n: fingerprint(path / n) for n in
                                 ("modelshield-cli", "modelshield-infer")}
                          for label, path in builds.items()})
    with tempfile.TemporaryDirectory(prefix="paired-load-") as temp:
        root = Path(temp)
        keys, key, scratch = root / "keys", root / "data.key", root / "scratch"
        scratch.mkdir(mode=0o700)
        public = keys / "publisher.pub.pem"
        cli = builds["baseline"] / "modelshield-cli"
        command(cli, "keygen", keys)
        command(cli, "data-keygen", key)
        for size in (*SIZES, LOCK["model"]["bytes"]):
            real = size == LOCK["model"]["bytes"]
            source = WEIGHTS if real else root / "input"
            if not real:
                with source.open("wb") as file:
                    file.truncate(size)
            package = root / str(size)
            manifest = json.loads(command(cli, "pack-sealed", source, package, "demo",
                                          "v1", keys / "publisher.pem", key))
            check(fingerprint(package / "weights.bin") == manifest["sha256"], "payload drift")
            options = ["--public-key", public, "--data-key", key, "--scratch", scratch,
                       "--model-id", "demo", "--model-version", "v1",
                       "--payload-sha256", manifest["sha256"]]
            for index in range(-1, rounds):  # discard one warmup per build and size
                for label in order(index):
                    row = dict(build=label, round=index, bytes=size)
                    if real:
                        records = dict(starts=[], latency=[])
                        cli_run(builds[label], package, options, "sealed", index, 0, 1, records)
                        row.update(records["starts"][0], answer=records["latency"][0]["answer"])
                    else:
                        start = perf_counter()
                        raw = command(builds[label] / "modelshield-cli", "verify-sealed",
                                      package, public, key, "demo", "v1")
                        row["verify_ms"] = round((perf_counter() - start) * 1000, 5)
                        check(json.loads(raw) == manifest, "verification mismatch")
                    check(not any(scratch.iterdir()), "scratch residue")
                    if index >= 0:
                        samples.append(row)
    return data


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--baseline", type=Path)
    mode.add_argument("--replay", type=Path)
    parser.add_argument("--candidate", type=Path, default=ROOT / "build/inference")
    parser.add_argument("--rounds", type=int, default=6, choices=range(4, 31, 2))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.replay:
        report = json.loads(args.replay.read_text())
        check(report["summary"] == summary(report["data"]), "summary changed")
    else:
        if not args.output or args.output.exists():
            parser.error("choose a fresh --output")
        observations = collect(dict(baseline=args.baseline.resolve(),
                                    candidate=args.candidate.resolve()), args.rounds)
        report = dict(data=observations, summary=summary(observations))
        with args.output.open("x") as out:
            json.dump(report, out, indent=2, allow_nan=False)
            out.write("\n")
    print(json.dumps(report["summary"], indent=2))
