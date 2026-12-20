"""Compare v1 loading, v2 admission and v2 restart using the pinned GGUF."""
import argparse
import json
from pathlib import Path
import platform
import statistics
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MODEL = json.loads((ROOT / "inference/lock.json").read_text())["model"]


def sample(build, root, rounds):
    subprocess.run([sys.executable, "-I", ROOT / "tools/prepare_inference.py", "--model", "--check"],
                   check=True, stdout=subprocess.DEVNULL)
    weights = ROOT / "models" / MODEL["filename"]
    keys, admin, key, scratch, v1, v2 = [root / f for f in ("keys", "admin", "key", "tmp", "v1", "v2")]
    scratch.mkdir(mode=0o700)

    def cli(*args):
        return json.loads(subprocess.check_output([build / "modelshield-cli", *args], timeout=180))

    cli("keygen", keys)
    cli("keygen", admin)
    cli("data-keygen", key)
    pub = keys / "publisher.pub.pem"
    signer = keys / "publisher.pem"
    cli("pack-sealed", weights, v1, "demo", "v1", signer, key)
    cli("pack-release", weights, v2, "demo", "v1", signer, key, "lab", "7")
    signer.unlink()
    (admin / "publisher.pem").unlink()
    rows = []
    answer = None
    for i in range(rounds):
        fresh, restart = root / f"fresh{i}", root / f"restart{i}"
        for store in (fresh, restart):
            cli("trust-init", store, "demo", "lab", pub, admin / "publisher.pub.pem", "1")
        cli("admit", v2, pub, key, scratch, "demo", "v1", restart)
        order = [("v1", None), ("advance", fresh), ("restart", restart)]
        offset = i % len(order)
        for name, store in order[offset:] + order[:offset]:
            args = [build / "modelshield-infer", v2 if store else v1, "--loader", "sealed",
                    "--model-id", "demo", "--model-version", "v1", "--public-key", pub,
                    "--data-key", key, "--scratch", scratch, "--ctx", "128", "--threads", "4",
                    "--max-tokens", "4", "--prompt", "Two plus two is"]
            if store:
                args.extend(["--trust-store", store])
            ready, completion = map(json.loads, subprocess.check_output(args, timeout=180).splitlines())
            if answer is None:
                answer = completion["text"]
            if (not answer or answer != completion["text"] or ready["engine_calls"] != 1 or
                    any(scratch.iterdir()) or (store and cli("trust-status", store)["highest"] != 7)):
                raise RuntimeError("unexpected inference result or admission state")
            rows.append({"trial": i + 1, "path": name,
                         "snapshot_bytes": (store / "trust.state").stat().st_size if store else 0,
                         **{k: round(ready[k], 3) for k in ("load_ms", "verify_decrypt_ms", "peak_rss_mib")}})
    return rows


def summarize(rows):
    result = {}
    for path in ("v1", "advance", "restart"):
        samples = [r for r in rows if r["path"] == path]
        result[path] = {k: round(statistics.median(row[k] for row in samples), 3)
                        for k in ("load_ms", "verify_decrypt_ms", "peak_rss_mib", "snapshot_bytes")}
        if path == "v1":
            baseline = {r["trial"]: r["load_ms"] for r in samples}
        else:
            result[path]["paired_load_delta_ms"] = round(statistics.median(
                r["load_ms"] - baseline[r["trial"]] for r in samples), 3)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=Path, default=ROOT / "build/inference")
    parser.add_argument("--rounds", type=int, default=6, choices=range(1, 31))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        measurements = sample(args.build.resolve(), Path(tmp), args.rounds)
    print(json.dumps({"system": platform.system(), "arch": platform.machine(),
                      "model_sha256": MODEL["sha256"], "scratch_bytes": MODEL["bytes"],
                      "medians": summarize(measurements), "samples": measurements}, indent=2))
