"""Compare three bounded FIFO configurations with a fixed four-thread budget."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import platform
from math import ceil
from pathlib import Path
import subprocess
import sys
from threading import Barrier
from time import monotonic

sys.path.insert(0, str(Path(__file__).resolve().parent))
from queue_soak import ROOT, OTHER, c, check, managed, trend


def quantiles(values):
    ordered = sorted(values)
    return {f"p{q}": ordered[ceil(len(values)*q/100)-1] for q in (50, 95, 99)}


def rss(pid):
    value = int(subprocess.check_output(["ps", "-p", str(pid), "-o", "rss="], timeout=5))
    check(value > 0, "missing RSS")
    return value


def compare(build, waves):
    samples = []
    reference = []
    with managed(build) as (args, scratch, _, _):
        for slots, weights in ((1, "independent"), (2, "independent"), (2, "shared")):
            options = [*args, "--ctx", "1024", "--max-tokens", "16", "--threads", str(4//slots),
                       "--queue-limit", str(3-slots), "--contexts", str(slots), "--weights", weights]
            with c.process(options, resident=True) as take:
                listening = take()[1]
                check(listening["event"] == "listening", "bind failure")
                c.connect.port = listening["port"]
                startup, ready = take()
                check(ready["status"] == "ready", "load failure")
                result, answers = measure(take, waves, scratch, slots, weights)
                if reference:
                    check(answers == reference, "inconsistent answers across modes")
                reference = answers
                samples.append(dict(slots=slots, weights=weights, startup_ms=startup, **result))
    return report(waves, samples)


def report(waves, samples):
    return dict(schema=1, waves=waves, results=samples, os=platform.system(),
                architecture=platform.machine(), model_sha256=c.LOCK["model"]["sha256"],
                llama_revision=c.LOCK["llama_cpp"]["revision"], clients=3, threads=4)


def measure(take, waves, scratch, slots, weights):
    baseline = []
    for i, prompt in enumerate((c.SHORT, OTHER)):
        reply = c.request(f"ref-{i}", prompt)
        check(c.event(take, reply["id"])["serial"] == i+1, "reference serial")
        baseline.append(reply["answer"])
    check(len(set(baseline)) == 2, "indistinguishable controls")
    loads = 1 if weights == "shared" else slots
    latencies, waits, memory = [], [], []
    counts = [0]*slots
    with ThreadPoolExecutor(max_workers=3) as pool:
        start = monotonic()
        for wave in range(waves):
            barrier = Barrier(3)
            jobs = {}
            for i in range(3):
                rid = f"wave-{wave}-{i}"
                choice = (wave+i) % 2
                jobs[rid] = choice, pool.submit(c.request, rid, (c.SHORT, OTHER)[choice], None, barrier)
            serials = set(range(3+3*wave, 6+3*wave))
            for _ in range(3):
                row = take()[1]
                check(row["event"] == "generation" and row["status"] == "ok"
                      and row["queue_us"] >= 0, "invalid generation")
                serials.remove(row["serial"])
                choice, job = jobs.pop(row["request_id"])
                result = job.result(timeout=140)
                check(result["code"] == 200 and result["answer"] == baseline[choice], "wrong answer")
                slot = row["slot"] if slots > 1 else 0
                check(0 <= slot < slots, "bad slot")
                counts[slot] += 1
                latencies.append(result["ms"])
                waits.append(row["queue_us"])
            state = c.state()
            check(state["loads"] == loads and state["attempts"] == 5+3*wave and
                  state["status"] == "ready" and not state["queued"] and not state["busy"]
                  and not state.get("active") and not list(scratch.iterdir()), "drain failure")
            if wave % 8 == 0 or wave == waves-1:
                memory.append(rss(take.pid))
        elapsed = monotonic()-start
    check(min(counts) > 0, "unused slot")
    return dict(by_slot=counts, loads=loads, elapsed_s=round(elapsed, 3),
                requests_s=round(len(latencies)/elapsed, 3), latency_ms=quantiles(latencies),
                queue_us=quantiles(waits), drained_rss_kib=trend(memory)), baseline


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--waves", type=int, default=128)
    args = parser.parse_args()
    if not 4 <= args.waves <= 10000:
        parser.error("waves must be in 4..10000")
    print(json.dumps(compare(ROOT / "build/inference", args.waves), indent=2))
