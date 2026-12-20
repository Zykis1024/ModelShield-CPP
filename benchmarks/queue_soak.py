"""Repeated mixed failures and concurrent generations in one managed process."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from math import ceil
from pathlib import Path
import platform
from statistics import median
import sys
import tempfile
from threading import Barrier
from time import monotonic

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "benchmarks"))
from phase7 import collect as c
from phase7.collect import check

OTHER = {**c.SHORT, "messages": [{"role": "user", "content": "Write a long story about a lonely robot."}]}
OVERSIZE = {**c.SHORT, "messages": [{"role": "user", "content": " a" * 1200}]}


def reconcile(rows, replies, serial, expected):
    ids = {reply["id"]: reply for reply in replies}
    check(len(ids) == len(rows) == len(replies) == 3, "response count")
    for row in rows:
        serial += 1
        rid = row["request_id"]
        check(row["event"] == "generation" and row["status"] == "ok" and rid in ids
              and row["serial"] == serial and not row.get("metrics_error"), "generation correlation")
        reply = ids.pop(rid)
        check(reply["code"] == 200 and reply["answer"] == expected[rid]
              and row["initial_kv_position"] == -1 and row["generated_tokens"] == 16, "state divergence")
        check(all(type(row[k]) is int and row[k] > 0 for k in ("fds", "rss_kib"))
              and row["queue_us"] >= 0, "invalid resource sample")
    return serial


def trend(samples):
    n = max(1, len(samples)//4)
    return dict(window=n, first=median(samples[:n]), last=median(samples[-n:]),
                delta=median(samples[-n:]) - median(samples[:n]), maximum=max(samples))


def exercise(take, waves, scratch):
    start = monotonic()
    baseline = []
    for i, prompt in enumerate((c.SHORT, OTHER)):
        reply = c.request(f"reference-{i}", prompt)
        check(reply["code"] == 200, "reference failed")
        row = c.event(take, reply["id"])
        check(row["serial"] == i+1, "initial serial")
        baseline.append(reply["answer"])
    check(baseline[0] != baseline[1], "indistinguishable controls")
    serial = 2
    faults = 0
    rss, descriptors, waits, latencies = [], [], [], []
    with ThreadPoolExecutor(max_workers=3) as pool:
        for wave in range(waves):
            if wave % 8 == 0:
                for name, body, timeout, status in (("invalid_input", OVERSIZE, None, 422),
                                                    ("timeout", c.LONG, 10, 504)):
                    response = c.request(f"{name}-{wave}", body, timeout)
                    check(response["code"] == status and
                          response["error"] == ("generation_timeout" if timeout else "invalid_input")
                          and c.state()["attempts"] == serial + 1, "unexpected rejection")
                    serial += 1
                    check(c.event(take, response["id"], name)["serial"] == serial, "fault serial")
                    faults += 1
            gate = Barrier(3)
            expected, tasks = {}, []
            for i in range(3):
                rid = f"wave-{wave}-{i}"
                choice = (wave+i) % 2
                expected[rid] = baseline[choice]
                tasks.append(pool.submit(c.request, rid, (c.SHORT, OTHER)[choice], None, gate))
            replies = [t.result(timeout=140) for t in tasks]
            check(all(r["code"] == 200 for r in replies), "wave failed")
            rows = [take()[1] for _ in tasks]
            serial = reconcile(rows, replies, serial, expected)
            state = c.state()
            check(state["attempts"] == serial and state["loads"] == 1 and not state["busy"]
                  and state["queued"] == 0 and state["status"] == "ready", "queue failed to drain")
            check(not list(scratch.iterdir()), "scratch residue")
            # Only compare the last generation of each wave, with no queued peers.
            descriptors.append(rows[-1]["fds"])
            rss.append(rows[-1]["rss_kib"])
            waits.extend(row["queue_us"] for row in rows)
            latencies.extend(reply["ms"] for reply in replies)
    check(max(waits) > 0 and trend(descriptors)["delta"] <= 1, "resource regression")
    return dict(schema=1, os=platform.system(), architecture=platform.machine(),
                model_sha256=c.LOCK["model"]["sha256"], llama_revision=c.LOCK["llama_cpp"]["revision"],
                requests=serial, loads=1, waves=waves, concurrency=3, reference_requests=2,
                faults=faults, successful_generations=len(latencies)+2, duration_s=round(monotonic()-start, 3),
                p95_ms=sorted(latencies)[ceil(len(latencies)*.95)-1], queue_max_us=max(waits),
                last_generation_fds=trend(descriptors), last_generation_rss_kib=trend(rss))


def run(build, waves):
    c.command(sys.executable, "-I", ROOT / "tools/prepare_inference.py", "--model", "--check")
    with tempfile.TemporaryDirectory(prefix="ms-queue-") as tmp:
        root = Path(tmp)
        cli = build / "modelshield-cli"
        keys, key, pkg, scratch, store, admin = (root / p for p in
                                                ("keys", "data.key", "pkg", "scratch", "store", "admin"))
        scratch.mkdir(mode=0o700)
        for folder in (keys, admin):
            c.command(cli, "keygen", folder)
        c.command(cli, "data-keygen", key)
        public = keys / "publisher.pub.pem"
        c.command(cli, "trust-init", store, "demo", "lab", public, admin / "publisher.pub.pem", "1")
        manifest = json.loads(c.command(cli, "pack-release", c.WEIGHTS, pkg, "demo", "v1",
                                         keys / "publisher.pem", key, "lab", "7"))
        for folder in (keys, admin):
            (folder / "publisher.pem").unlink()
        args = [build / "modelshield-server", pkg, *c.COMMON, "--metrics", "1", "--queue-limit", "2",
                "--port", "0", "--trust-store", store, "--model-id", "demo", "--model-version", "v1",
                "--public-key", public, "--scratch", scratch, "--data-key", key, "--timeout-ms", "120000",
                "--payload-sha256", manifest["sha256"]]
        with c.process(args, resident=True) as take:
            listening = take()[1]
            check(listening["event"] == "listening", "bind failure")
            c.connect.port = listening["port"]
            info = take()[1]
            check(info["status"] == "ready" and info["engine_calls"] == 1, "load failure")
            pkg.rename(root / "offline-pkg")
            key.rename(root / "offline-key")
            result = exercise(take, waves, scratch)
        check(not list(scratch.iterdir()) and json.loads(c.command(cli, "trust-status", store))["highest"] == 7,
              "post-shutdown state")
        return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, default=ROOT / "build/inference")
    parser.add_argument("--waves", type=int, default=128)
    args = parser.parse_args()
    if not 4 <= args.waves <= 10000:
        parser.error("waves must be in 4..10000")
    print(json.dumps(run(args.build, args.waves), indent=2))
