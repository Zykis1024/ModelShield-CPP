"""One-command release checks and reproducible CPU performance experiments."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from phase7.analysis import gate, summarize
from phase7.charts import chart
from phase7.collect import ROOT, collect


def save_records(path, data):
    metadata = {k: v for k, v in data.items() if not isinstance(v, list)}
    with path.open("x", encoding="utf-8") as out:
        def write(group, row):
            print(json.dumps([group, row], ensure_ascii=False, separators=(",", ":"), allow_nan=False), file=out)
        write("meta", metadata)
        for key, rows in data.items():
            if isinstance(rows, list):
                for row in rows:
                    write(key, row)


def replay(path):
    with path.open(encoding="utf-8") as stream:
        tag, data = json.loads(next(stream))
        if tag != "meta":
            raise ValueError("observations must start with metadata")
        for line in stream:
            key, row = json.loads(line)
            if key not in ("starts", "latency", "bursts", "soak", "recovery", "lengths"):
                raise ValueError("unexpected observation type")
            data.setdefault(key, []).append(row)
    return data


def report(data, output, baseline=None):
    output.mkdir(parents=True, exist_ok=False)
    save_records(output / "observations.jsonl", data)
    summary = summarize(data)
    (output / "summary.json").write_text(json.dumps(summary, indent=2, allow_nan=False)+"\n")
    (output / "dashboard.svg").write_text(chart(data, summary), encoding="utf-8")
    failures = gate(summary, baseline)
    verdict = {"baseline_compared": baseline is not None, "failures": failures}
    (output / "verdict.json").write_text(json.dumps(verdict, indent=2)+"\n")
    print("Report:", output)
    print("Profile:", summary["env"]["profile"], " | soak latency, ms:", summary["soak"]["latency"])
    for failure in failures:
        print("REVIEW:", failure, file=sys.stderr)
    return 1 if failures else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepared", action="store_true", help="reuse build/inference and skip CTest")
    parser.add_argument("--smoke", action="store_true", help="short functional check, no timing gate")
    parser.add_argument("--soak", type=int, help="number of sequential requests (default 1200)")
    parser.add_argument("--replay", type=Path, help="regenerate reports from observations.jsonl without running models")
    parser.add_argument("--baseline", type=Path, help="summary.json from a comparable full run")
    parser.add_argument("--output", type=Path, help="new report directory (never overwrite an existing run)")
    args = parser.parse_args()
    if args.replay and (args.prepared or args.smoke or args.soak is not None):
        parser.error("replay uses the recorded workload")
    if args.smoke and (args.soak is not None or args.baseline):
        parser.error("smoke has a fixed size and cannot compare baselines")
    if args.soak is not None and not 100 <= args.soak <= 100000:
        parser.error("--soak must be between 100 and 100000")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
    output = args.output or ROOT / "build/acceptance" / stamp
    if output.exists():
        parser.error("output directory exists")
    baseline = json.loads(args.baseline.read_text()) if args.baseline else None
    if args.replay:
        data = replay(args.replay)
    else:
        if not args.prepared:
            for cmd in ([sys.executable, "-I", "tools/prepare_inference.py", "--model", "--check"],
                        ["cmake", "--preset", "inference", "-DMODELSHIELD_REAL_TESTS=ON"],
                        ["cmake", "--build", "--preset", "inference", "--parallel", "4"],
                        ["ctest", "--preset", "inference", "--output-on-failure"]):
                subprocess.run(cmd, cwd=ROOT, check=True)
        data = collect(ROOT / "build/inference", args.smoke, 5 if args.smoke else (args.soak or 1200))
    return report(data, output, baseline)


if __name__ == "__main__":
    sys.exit(main())
