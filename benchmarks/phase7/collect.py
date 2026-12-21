"""Collect local observations. Never persist prompts, completions, keys or user paths."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import http.client
import itertools
import json
from pathlib import Path
import platform
import queue
import subprocess
import sys
import tempfile
import threading
from time import monotonic as now, sleep

ROOT = Path(__file__).resolve().parents[2]
LOCK = json.loads((ROOT / "inference/lock.json").read_text())
WEIGHTS = ROOT / "models" / LOCK["model"]["filename"]
PROMPT = "Write one paragraph about how rain forms."
CHAT = "/v1/chat/completions"
SHORT = {"model": "modelshield-local", "stream": False, "max_tokens": 16,
         "messages": [{"role": "user", "content": PROMPT}]}
LONG = {**SHORT, "messages": [{"role": "user", "content": " hello" * 400 + " " + PROMPT}]}
COMMON = ["--threads", "4", "--ctx", "1024", "--max-tokens", "16"]
TIMES = ("manifest_ms", "stream_ms", "verify_decrypt_ms", "engine_ms")


def check(value, message):
    if not value:
        raise RuntimeError(message)


def ms(start):
    return round((now() - start) * 1000, 4)


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def command(*args):
    return subprocess.check_output(args, timeout=240, text=True).strip()


def environment(build, smoke, soak):
    cache = {}
    for line in (build / "CMakeCache.txt").read_text().splitlines():
        if ":" in line and "=" in line and not line.startswith(("#", "//")):
            cache[line.split(":", 1)[0]] = line.split("=", 1)[1]
    cpu = (command("sysctl", "-n", "machdep.cpu.brand_string") if sys.platform == "darwin" else
           next((s.split(":", 1)[1].strip() for s in Path("/proc/cpuinfo").read_text().splitlines()
                 if s.startswith("model name")), platform.machine()))
    check(cache.get("CMAKE_BUILD_TYPE") == "Release" and cache.get("MODELSHIELD_SANITIZE") == "OFF",
          "Use a Release build without sanitizers")
    return dict(schema=1, profile="smoke" if smoke else "full", os=platform.system(),
                kernel=platform.release(), arch=platform.machine(), cpu=cpu, threads=4, ctx=1024,
                max_tokens=16, prompt_sha256=digest(PROMPT), model_sha256=LOCK["model"]["sha256"],
                llama_revision=LOCK["llama_cpp"]["revision"], soak=soak, rounds=1 if smoke else 6,
                warmups=1 if smoke else 3, samples=2 if smoke else 30, waves=1 if smoke else 20,
                compiler=command(cache["CMAKE_CXX_COMPILER"], "--version").splitlines()[0],
                flags=cache["CMAKE_CXX_FLAGS_RELEASE"], native=cache["GGML_NATIVE"])


@contextmanager
def process(args, resident=False):
    # Drain continuously: an unread pipe otherwise stalls a long-lived server.
    lines = queue.Queue()
    start = now()
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def drain():
        for line in proc.stdout:
            lines.put((ms(start), line))
        lines.put(None)

    thread = threading.Thread(target=drain, daemon=True)
    thread.start()

    def take():
        item = lines.get(timeout=240)
        check(item is not None, "process ended before expected event")
        return item[0], json.loads(item[1])

    try:
        take.pid = proc.pid
        yield take
        if resident:
            proc.terminate()
        check(proc.wait(timeout=60) == 0, "process exit failure")
        if resident:
            check(take()[1]["event"] == "stopped", "missing shutdown")
        check(lines.get(timeout=5) is None, "extra process output")
        check(not proc.stderr.read(), "unexpected diagnostics")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        thread.join(timeout=3)
        proc.stdout.close()
        proc.stderr.close()


def completion(event, answer, tokens=16):
    check(event["initial_kv_position"] == -1 and event["generated_tokens"] == 16 and
          event["prompt_tokens"] == tokens and event["decode_ms"] > 0 and
          0 < event["first_token_ms"] <= event["total_ms"], "unexpected token measurements")
    return dict(engine_ms=round(event["total_ms"], 4), ttft_ms=round(event["first_token_ms"], 4),
                tokens_s=round(15000 / event["decode_ms"], 4), answer=answer)


def startup(mode, trial, ready, wall):
    row = dict(mode=mode, trial=trial, ready_ms=wall)
    if mode != "raw":
        check(ready["engine_calls"] == 1 and ready["manifest_ms"] > 0 and ready["stream_ms"] > 0
              and ready["manifest_ms"] + ready["stream_ms"] <= ready["verify_decrypt_ms"],
              "incomplete load timing")
        row.update({k: round(ready[k], 5) for k in TIMES})
    else:
        row["engine_ms"] = round(ready["load_ms"], 5)
    return row


def cli_run(build, package, options, mode, trial, warm, count, records):
    source = [WEIGHTS, "--loader", "handle"] if mode == "raw" else [package, "--loader", "sealed", *options]
    with process([build / "modelshield-infer", *source, *COMMON, "--prompt", PROMPT,
                  "--repeat", str(warm + count)]) as take:
        wall, info = take()
        check(info["event"] == "ready" and info["revision"] == LOCK["llama_cpp"]["revision"],
              "unexpected engine")
        start = startup(mode, trial, info, wall)
        for i in range(warm + count):
            _, row = take()
            check(row["event"] == "completion" and row["index"] == i and row["text"]
                  and row["finish_reason"] == "length", "incomplete generation")
            if i >= warm:
                records["latency"].append(dict(mode=mode, trial=trial, index=i-warm,
                    **completion(row, digest(row["text"]))))
        start["peak_mib"] = round(row["peak_rss_mib"], 3)
        records["starts"].append(start)


def connect():
    return http.client.HTTPConnection("127.0.0.1", connect.port, timeout=135)


def state():
    client = connect()
    try:
        client.request("GET", "/readyz")
        return json.loads(client.getresponse().read())
    finally:
        client.close()


def request(rid, body=SHORT, timeout=None, barrier=None):
    headers = {"Content-Type": "application/json", "X-Request-ID": rid}
    if timeout:
        headers["X-Timeout-Ms"] = str(timeout)
    data = json.dumps(body).encode()
    client = connect()
    if barrier:
        barrier.wait(timeout=15)
    t = now()
    try:
        client.request("POST", CHAT, data, headers)
        response = client.getresponse()
        data = response.read()
        elapsed = ms(t)
        check(response.getheader("X-Request-ID") == rid, "request correlation failed")
        result = json.loads(data)
        row = dict(id=rid, code=response.status, ms=elapsed)
        if response.status == 200:
            choice, = result["choices"]
            check(choice["message"]["role"] == "assistant" and choice["message"]["content"]
                  and choice["finish_reason"] == "length" and result["model"] == SHORT["model"],
                  "unexpected HTTP completion")
            row["answer"] = digest(choice["message"]["content"])
        else:
            row["error"] = result["error"]["code"]
        return row
    finally:
        client.close()


def event(take, rid, status="ok"):
    _, row = take()
    check(row["event"] == "generation" and row["status"] == status and row["request_id"] == rid
          and not row.get("metrics_error"), "inconsistent server telemetry")
    return row


def input_lengths(take, records, samples):
    for i in range(samples + 1):
        for pad in ((0, 64, 192) if i % 2 == 0 else (192, 64, 0)):
            body = {**SHORT, "messages": [{"role": "user", "content":
                    " hello"*pad + " " + PROMPT if pad else PROMPT}]}
            result = request(f"length-{i}-{pad}", body)
            check(result["code"] == 200, "length sweep failed")
            ev = event(take, result["id"])
            timing = completion(ev, result["answer"], 16 + pad)
            if i:
                records["lengths"].append(dict(tokens=16+pad, ms=result["ms"], **timing))


def pressure(take, records, waves):
    # Independent synchronized bursts, no retries. Rotate order to spread thermal effects.
    with ThreadPoolExecutor(max_workers=8) as workers:
        for wave in range(waves):
            levels = [1, 2, 4, 8]
            rot = wave % len(levels)
            for n in levels[rot:] + levels[:rot]:
                release = []
                barrier = threading.Barrier(n + 1, action=lambda: release.append(now()))
                jobs = [workers.submit(request, f"b-{wave}-{n}-{j}", SHORT, None, barrier)
                        for j in range(n)]
                barrier.wait(timeout=15)
                start = release[0]
                rows = [job.result(timeout=150) for job in jobs]
                elapsed = ms(start)
                successful = {r["id"] for r in rows if r["code"] == 200}
                check(successful and all(r["code"] == 200 or (r["code"] == 503 and
                      r["error"] == "model_busy") for r in rows), "unexpected pressure result")
                while successful:
                    _, ev = take()
                    check(ev["status"] == "ok" and ev["initial_kv_position"] == -1 and
                          ev["request_id"] in successful, "burst admission mismatch")
                    successful.remove(ev["request_id"])
                records["bursts"].append(dict(concurrency=n, wave=wave, wall_ms=elapsed, rows=rows))


def recover(take, records, repeats):
    for i in range(repeats):
        for kind in ("timeout", "disconnect"):
            rid = f"{kind}-{i}"
            if kind == "timeout":
                failed = request(rid, LONG, 10)
                check(failed["code"] == 504 and failed["error"] == "generation_timeout", "timeout failed")
                start = now()
                ev = event(take, rid, "timeout")
            else:
                client = connect()
                try:
                    client.request("POST", CHAT, json.dumps(LONG), {"Content-Type": "application/json",
                                   "X-Request-ID": rid})
                    until = now() + 5
                    while not state()["busy"]:
                        check(now() < until, "did not observe occupied slot")
                        sleep(.002)
                    sleep(.025)  # allow prefill to start before disconnect
                    start = now()
                finally:
                    client.close()
                ev = event(take, rid, "cancelled")
            while state()["busy"]:
                check(now() - start < 120, "slot not released")
            free = ms(start)
            ok = request("after-" + rid)
            check(ok["code"] == 200, "recovery request failed")
            event(take, ok["id"])
            records["recovery"].append(dict(kind=kind, occupied_ms=ev["elapsed_ms"],
                    idle_ms=free, next_ms=ok["ms"], answer=ok["answer"]))


def soak_run(take, records, count):
    start = now()
    for i in range(count):
        response = request(f"s-{i}")
        check(response["code"] == 200, "sequential request failed")
        row = event(take, response["id"])
        values = completion(row, response["answer"])
        records["soak"].append(dict(index=i, elapsed_ms=ms(start), ms=response["ms"],
                   rss_kib=row["rss_kib"], peak_kib=row["peak_kib"], fds=row["fds"], **values))
        if (i+1) % 200 == 0:
            print(f"resident requests: {i+1}/{count}", flush=True)


def http_run(build, package, options, trial, warm, count, records, extended=False, invalid=False):
    env = records["env"]
    args = [build / "modelshield-server", package, *options, *COMMON, "--timeout-ms", "120000",
            "--metrics", "1", "--port", "0"]
    with process(args, resident=True) as take:
        _, listening = take()
        check(listening["event"] == "listening", "server could not bind")
        connect.port = listening["port"]
        wall, info = take()
        if invalid:
            rejected = request("invalid")
            check(info["status"] == "failed" and info["engine_calls"] == 0 and
                  rejected["code"] == 503 and rejected["error"] == "model_not_ready" and
                  state()["attempts"] == 0, "invalid package reached engine")
            records["invalid"] = dict(status=503, engine_calls=0, attempts=0)
            return
        check(info["status"] == "ready" and state()["loads"] == 1, "model not ready")
        start = startup("http", trial, info, wall)
        for i in range(warm + count):
            response = request(f"normal-{trial}-{i}")
            check(response["code"] == 200, "normal request failed")
            row = event(take, response["id"])
            if i >= warm:
                records["latency"].append(dict(mode="http", trial=trial, index=i-warm,
                    ms=response["ms"], **completion(row, response["answer"])))
        start["peak_mib"] = round(row["peak_kib"]/1024, 3)
        records["starts"].append(start)
        if extended:
            lengths = 1 if env["profile"] == "smoke" else 12
            input_lengths(take, records, lengths)
            pressure(take, records, env["waves"])
            recover(take, records, 1 if env["profile"] == "smoke" else 5)
            soak_run(take, records, env["soak"])
            final = state()
            admitted = sum(r["code"] == 200 for b in records["bursts"] for r in b["rows"])
            expected = warm + count + 3*(lengths+1) + admitted + 2*len(records["recovery"]) + env["soak"]
            check(final["attempts"] == expected and final["loads"] == 1 and not final["busy"],
                  "model load or request accounting mismatch")
            records["final"] = final


def collect(build, smoke, soak):
    command(sys.executable, "-I", ROOT / "tools/prepare_inference.py", "--model", "--check")
    env = environment(build, smoke, soak)
    cli = build / "modelshield-cli"
    result = dict(version=command(cli, "version"), env=env, starts=[], latency=[],
                  bursts=[], recovery=[], soak=[], lengths=[])
    with tempfile.TemporaryDirectory(prefix="ms-accept-") as tmp:
        root = Path(tmp)
        keys, key, scratch, package = [root / n for n in ("publisher", "data.key", "scratch", "demo.mspkg")]
        scratch.mkdir(mode=0o700)
        private = keys / "publisher.pem"
        public = keys / "publisher.pub.pem"
        command(cli, "keygen", keys)
        command(cli, "data-keygen", key)
        start = now()
        manifest = json.loads(command(cli, "pack-sealed", WEIGHTS, package, "demo", "v1", private, key))
        result["pack_ms"] = ms(start)
        private.unlink()
        check(json.loads(command(cli, "verify-sealed", package, public, key, "demo", "v1")) == manifest,
              "package verification failed")
        options = ["--public-key", public, "--data-key", key, "--scratch", scratch, "--model-id", "demo",
                   "--model-version", "v1", "--payload-sha256", manifest["sha256"]]
        orders = list(itertools.permutations(("raw", "sealed", "http")))
        # Put the long-lived server last; other processes cannot disturb its idle samples.
        orders = orders[1:] + orders[:1]
        if smoke:
            orders = [("raw", "sealed", "http")]
        for i, order in enumerate(orders):
            last = i == len(orders)-1
            warm, count = (env["warmups"], env["samples"]) if last else (0, 1)
            print(f"startup round {i+1}/{len(orders)}: {order}", flush=True)
            for mode in order:
                if mode == "http":
                    http_run(build, package, options, i, warm, count, result, extended=last)
                else:
                    cli_run(build, package, options, mode, i, warm, count, result)
        (package / "manifest.sig").write_bytes(bytes(64))
        http_run(build, package, options, -1, 0, 0, result, invalid=True)
        check(not list(scratch.iterdir()), "scratch residue")
    return result
