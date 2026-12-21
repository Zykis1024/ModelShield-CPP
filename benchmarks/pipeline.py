"""Interleave two readers on the same sealed package and compare deterministic output."""
import json
from pathlib import Path
import platform
from statistics import median
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from secure_inference import ROOT, LOCK, WEIGHTS, invoke, trial


def measure(build, root):
    cli = build / "modelshield-cli"
    keys, key, scratch, pkg = [root / name for name in ("keys", "key", "scratch", "pkg")]
    scratch.mkdir(mode=0o700)
    invoke(cli, "keygen", keys)
    invoke(cli, "data-keygen", key)
    private = keys / "publisher.pem"
    manifest = json.loads(invoke(cli, "pack-sealed", WEIGHTS, pkg, "demo", "v1", private, key))
    private.unlink()
    options = ["--public-key", keys / "publisher.pub.pem", "--data-key", key, "--scratch", scratch,
               "--model-id", "demo", "--model-version", "v1", "--payload-sha256", manifest["sha256"]]
    rows, answers = [], set()
    for flag in [0, 1, 1, 0] * 3:
        extra = ["--pipeline-reads"] if flag else []
        row, answer = trial(build / "modelshield-infer", pkg, "sealed", options + extra, 1)
        rows.append(dict(pipeline=bool(flag), **{k: v for k, v in row.items() if k != "samples"}))
        answers.add(answer)
        if list(scratch.iterdir()) or len(answers) > 1:
            raise RuntimeError("handoff mismatch")
    stats = {mode: {key: median(r[key] for r in rows if r["pipeline"] == (mode == "pipeline"))
                    for key in ("verify_decrypt_ms", "load_ms", "peak_rss_mib")}
             for mode in ("serial", "pipeline")}
    return dict(schema=1, arch=platform.machine(), system=platform.system(), records=rows,
                answer_sha256=answers.pop(), model_sha256=LOCK["model"]["sha256"], medians=stats)


if __name__ == "__main__":
    invoke(sys.executable, "-I", ROOT / "tools/prepare_inference.py", "--model", "--check")
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(measure(ROOT / "build/inference", Path(tmp)), indent=2))
