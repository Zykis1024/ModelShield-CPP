"""Loopback acceptance checks. All processes, packages and keys are short-lived."""
import contextlib
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import json
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "contracts/http/v1"
CHAT = "/v1/chat/completions"
SAMPLE = json.loads((SAMPLES / "request.json").read_text())
HOST = "127.0.0.1"


def payload(text, **extra):
    return {**SAMPLE, "messages": [{"role": "user", "content": text}], **extra}


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def call(port, path=CHAT, data=None, status=200, headers=None):
    connection = http.client.HTTPConnection(HOST, port, timeout=135)
    if data is not None and not isinstance(data, bytes):
        data = json.dumps(data, ensure_ascii=False).encode()
    try:
        connection.request("GET" if data is None else "POST", path, data,
                           {"Content-Type": "application/json", **(headers or {})})
        response = connection.getresponse()
        body = response.read()
        allowed = status if isinstance(status, tuple) else (status,)
        check(response.status in allowed, f"expected {allowed}, got {response.status}")
        check(response.getheader("Content-Type", "").startswith("application/json"), "not JSON")
        if headers and "X-Request-ID" in headers and response.status == 200:
            check(response.getheader("X-Request-ID") == headers["X-Request-ID"], "lost id")
        result = json.loads(body)
        if response.status >= 400 and path == CHAT:
            check(set(result["error"]) == {"code", "message"}, "invalid error response")
        return result
    finally:
        connection.close()


@contextlib.contextmanager
def server(*args):
    events = []
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        check(select.select([proc.stdout], [], [], 30)[0], "no startup event")
        event = json.loads(proc.stdout.readline())
        check(event["event"] == "listening", "failed to bind")
        yield event["port"], events, proc
    finally:
        if proc.poll() is None:
            proc.terminate()
        try:
            out, err = proc.communicate(timeout=90)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            raise
        check(proc.returncode == 0, f"server exit {proc.returncode}: {err[-300:]}")
        check(not err and not any(s in out for s in ("NEVER_EXPOSE", "SENSITIVE", "publisher.pem",
                                                     "data.key", "/private/", "request_body")),
              "unexpected diagnostic data")
        events.extend(json.loads(line) for line in out.splitlines())
        check(events[-1]["event"] == "stopped", "missing shutdown event")
        check(not any({"manifest_ms", "fds", "rss_kib", "first_token_ms"} & set(e) for e in events),
              "metrics must remain opt-in")


def wait_state(port, wanted="ready", busy=None, timeout=90):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        state = call(port, "/readyz", status=(200, 503) if wanted == "ready" else 503)
        if state["status"] == wanted and (busy is None or state["busy"] == busy):
            expected = 200 if wanted == "ready" else 503
            return call(port, "/readyz", status=expected)
        if state["status"] == "failed" and wanted == "ready":
            raise RuntimeError("model startup failed")
        time.sleep(0.01)
    raise RuntimeError("state transition timed out")


def slow_request(port):
    conn = http.client.HTTPConnection(HOST, port, timeout=10)
    conn.request("POST", CHAT, json.dumps(payload("slow")), {"Content-Type": "application/json"})
    wait_state(port, busy=True, timeout=2)
    return conn


def contract(port):
    check(call(port, "/healthz") == {"status": "live"}, "health")
    result = call(port, data=SAMPLE, headers={"X-Request-ID": "gw-2026-1"})
    expected = json.loads((SAMPLES / "response.json").read_text())
    expected["choices"][0]["message"]["content"] = SAMPLE["messages"][0]["content"]
    check(result == expected, "contract mismatch")
    long = "中" * 4096
    check(call(port, data=payload(long, max_tokens=1))["choices"][0]["finish_reason"] == "length",
          "UTF-8 boundary")
    for invalid in (payload(" "), payload("a\0b"), payload(long+"中"), payload("x", stream=True),
                    payload("x", stream=0), payload("x", model="other"), payload("x", max_tokens=True),
                    payload("x", max_tokens=-1), payload("x", max_tokens=129), payload("x", max_tokens=2**64-1),
                    payload("x", path="/tmp"), {}, [], {"messages": [], "model": SAMPLE["model"]},
                    {**SAMPLE, "messages": [{"role": "assistant", "content": "x"}]},
                    {**SAMPLE, "messages": SAMPLE["messages"] * 33},
                    b'{"model":"a","model":"b"}', b'[[[[[[[[[]]]]]]]]]'):
        call(port, data=invalid, status=422)
    call(port, data=b"{", status=400)
    call(port, data=b'{"a":"\xff"}', status=400)
    call(port, data=b"x" * (128 * 1024 + 1), status=413)
    call(port, data=SAMPLE, headers={"Content-Type": "text/plain"}, status=415)
    call(port, data=SAMPLE, headers={"X-Timeout-Ms": "99999"}, status=422)
    call(port, data=SAMPLE, headers={"X-Request-ID": "bad id"}, status=422)
    call(port, CHAT+"?secret=SENSITIVE", SAMPLE, status=400)
    call(port, "/absent", status=404)
    call(port, data=payload("overflow"), status=422)
    call(port, data=payload("fail"), status=500)
    call(port, data=payload("SENSITIVE"))


def control(port):
    conn = slow_request(port)
    try:
        check(call(port, data=SAMPLE, status=503)["error"]["code"] == "model_busy", "busy")
        call(port, "/healthz")
    finally:
        conn.close()
    wait_state(port, busy=False, timeout=1.5)
    check(call(port, data=payload("slow"), headers={"X-Timeout-Ms": "40"}, status=504)
          ["error"]["code"] == "generation_timeout", "timeout")
    call(port, data=SAMPLE)
    check(wait_state(port)["attempts"] == 3, "busy request entered generator")


def queue_control(port):
    def wait_depth(expected):
        until = time.monotonic() + 2
        while time.monotonic() < until:
            if wait_state(port)["queued"] == expected:
                return
            time.sleep(0.01)
        raise RuntimeError("unexpected queue depth")

    with contextlib.ExitStack() as stack:
        active = stack.enter_context(contextlib.closing(slow_request(port)))
        call(port, data=SAMPLE, headers={"X-Timeout-Ms": "60"}, status=504)
        wait_depth(0)

        def submit(name, depth):
            conn = stack.enter_context(contextlib.closing(http.client.HTTPConnection(HOST, port, timeout=5)))
            conn.request("POST", CHAT, json.dumps(payload(name)),
                         {"Content-Type": "application/json", "X-Request-ID": name})
            wait_depth(depth)
            return conn

        gone = submit("abandoned", 1)
        first = submit("first", 2)
        check(call(port, data=SAMPLE, status=503)["error"]["code"] == "model_busy", "overflow")
        call(port, "/healthz")
        gone.close()
        wait_depth(1)
        second = submit("second", 2)
        check(wait_state(port)["attempts"] == 1, "queue consumed inference slots")
        active.close()
        for conn, name in [(first, "first"), (second, "second")]:
            reply = conn.getresponse()
            check(reply.status == 200 and json.loads(reply.read())["choices"][0]["message"]["content"]
                  == name, "wrong queued result")
        wait_depth(0)
        check(wait_state(port, busy=False)["attempts"] == 3, "queue attempt count")


def dual(binary):
    with server(binary, "partial") as (port, _, _):
        state = wait_state(port, "failed")
        check(state["loads"] == state["active"] == 0, "partial pool published")
        call(port, data=SAMPLE, status=503)

    with server(binary, "dual") as (port, events, _):
        check(wait_state(port)["loads"] == 2, "incomplete pool")
        with contextlib.ExitStack() as stack:
            def send(name, text):
                conn = stack.enter_context(contextlib.closing(http.client.HTTPConnection(HOST, port, timeout=6)))
                conn.request("POST", CHAT, json.dumps(payload(text)),
                             {"Content-Type": "application/json", "X-Request-ID": name})
                return conn

            def expect(active, queued):
                end = time.monotonic() + 2
                while time.monotonic() < end:
                    row = wait_state(port)
                    if (row["active"], row["queued"]) == (active, queued):
                        return
                    time.sleep(.005)
                raise RuntimeError("unexpected pool state")

            first = send("active-a", "slow")
            expect(1, 0)
            second = send("active-b", "slow")
            expect(2, 0)
            call(port, data=SAMPLE, status=504, headers={"X-Timeout-Ms": "50"})
            waiting = send("queued", "next")
            expect(2, 1)
            call(port, "/healthz")
            call(port, data=SAMPLE, status=503)
            first.close()
            reply = waiting.getresponse()
            check(reply.status == 200 and json.loads(reply.read())["choices"][0]["message"]["content"]
                  == "next", "cancel did not release the correct slot")
            expect(1, 0)
            second.close()
            expect(0, 0)
        check(wait_state(port)["attempts"] == 3, "refusal entered engine")
    slots = {row["request_id"]: row["slot"] for row in events if row["event"] == "generation"}
    check(slots["queued"] == slots["active-a"] != slots["active-b"], "slot isolation")


def parallel_real(args, scratch):
    args[args.index("--queue-limit")+1] = "1"
    for bad in (["--weights", "shared"], ["--weights", "unknown"],
                ["--contexts", "2", "--weights", "shared", "--listen", "internal"],
                ["--contexts", "3"], ["--contexts", "2", "--threads", "17"],
                ["--contexts", "2", "--ctx", "8192"], ["--contexts", "2", "--max-mib", "1025"]):
        check(subprocess.run([*args, *bad], capture_output=True, timeout=10).returncode == 2,
              "invalid concurrency budget")
    args.extend(["--contexts", "2", "--threads", "2"])
    baseline = parallel_case(args, scratch, False)
    check(parallel_case(args, scratch, True) == baseline, "shared weights changed output")


def parallel_case(args, scratch, shared):
    with server(*args, "--weights", "shared" if shared else "independent") as (port, events, _):
        ready = wait_state(port)
        check(ready["loads"] == (1 if shared else 2) and
              ready.get("shared_weights", False) is shared, "wrong residency")
        bodies = [payload("Write one paragraph about rain.", max_tokens=16),
                  payload("Write a long story about the moon.", max_tokens=16)]

        def request(i):
            return call(port, data=bodies[i % 2], headers={"X-Request-ID": f"p-{i}"})["choices"][0]

        reference = [request(i) for i in (0, 1)]
        check(reference[0] != reference[1], "weak controls")
        with ThreadPoolExecutor(max_workers=3) as pool:
            for i in range(2, 14, 3):
                result = list(pool.map(request, range(i, i + 3)))
                check(result == [reference[j % 2] for j in range(i, i + 3)], "cross-request state")
        status = wait_state(port)
        check(status["attempts"] == 14 and status["active"] == status["queued"] == 0
              and not list(scratch.iterdir()), "residue")
    check(events[-1]["loads"] == (1 if shared else 2), "unexpected reload")
    generations = [row for row in events if row["event"] == "generation"]
    check(len(generations) == 14 and {r["slot"] for r in generations} == {0, 1}
          and {r["serial"] for r in generations} == set(range(1, 15)), "generation accounting")
    return reference


def test_fixture(binary, case):
    with server(binary, *(["queue"] if case == "queue" else [])) as (port, events, process):
        if case == "startup":
            check(call(port, "/readyz", status=503)["status"] == "loading", "loading")
            check(call(port, data=SAMPLE, status=503) ==
                  json.loads((SAMPLES / "unavailable.json").read_text()), "not ready")
        check(wait_state(port)["loads"] == 1, "load count")
        if case == "contract":
            contract(port)
        elif case == "queue":
            queue_control(port)
        elif case == "control":
            control(port)
        elif case == "shutdown":
            conn = slow_request(port)
            process.terminate()
            process.wait(timeout=2)
            conn.close()
    outcomes = [e["status"] for e in events if e["event"] == "generation"]
    if case == "queue":
        entries = [e for e in events if e["event"] == "generation"]
        check(outcomes == ["cancelled", "ok", "ok"] and
              [e["request_id"] for e in entries[1:]] == ["first", "second"] and
              all(e["queue_us"] > 0 for e in entries[1:]), "queue order or wait accounting")
    if case == "control":
        check(outcomes == ["cancelled", "timeout", "ok"], "wrong outcomes")
    if case == "shutdown":
        check(outcomes == ["cancelled"], "shutdown did not cancel")
    if case == "startup":
        check(not outcomes, "generated before ready")


def protected(build, weights, tmp, managed=False, parallel=False):
    cli, binary = build / "modelshield-cli", build / "modelshield-server"
    keys, key, pkg, scratch = (tmp / n for n in ("keys", "data.key", "pkg", "scratch"))
    scratch.mkdir(mode=0o700)

    def command(*args):
        return json.loads(subprocess.check_output([cli, *args], timeout=180))

    command("keygen", keys)
    command("data-keygen", key)
    private = keys / "publisher.pem"
    if managed:
        command("keygen", tmp / "offline-admin")
        store = tmp / "store"
        command("trust-init", store, "demo", "lab", keys / "publisher.pub.pem",
                tmp / "offline-admin/publisher.pub.pem", "1")
        manifest = command("pack-release", weights, pkg, "demo", "v1", private, key, "lab", "7")
    else:
        manifest = command("pack-sealed", weights, pkg, "demo", "v1", private, key)
    private.unlink()
    args = [binary, pkg, "--port", "0", "--model-id", "demo", "--model-version", "v1",
            "--scratch", scratch, "--public-key", keys / "publisher.pub.pem",
            "--data-key", key, "--timeout-ms", "120000", "--payload-sha256", manifest["sha256"]]
    if managed:
        args.extend(["--trust-store", store, "--queue-limit", "2"])
    if parallel:
        return parallel_real(args, scratch)
    with server(*args) as (port, events, _):
        start = time.monotonic()
        wait_state(port)
        for probe in ("live", "ready"):
            subprocess.run([binary, "--probe", probe, str(port)], check=True, timeout=5)
        ready_ms = round((time.monotonic()-start)*1000, 2)
        check(not list(scratch.iterdir()), "scratch residue")
        # Remove access to inputs. A later reload would fail.
        key.rename(tmp / "offline")
        pkg.rename(tmp / "offline-pkg")
        text = "Write one paragraph about how rain forms."
        a, b = payload(text, max_tokens=16), payload("请只回答一个数字，二加二等于几？", max_tokens=16)
        choices = [call(port, data=body)["choices"][0] for body in (a, b, a)]
        check(choices[0] == choices[2] and choices[1] != choices[0], "state leaked")
        check([c["finish_reason"] for c in choices] == ["length", "stop", "length"], "finish")
        call(port, data=payload(" a"*1200), status=422)
        call(port, data=payload(" hello"*400), headers={"X-Timeout-Ms": "10"}, status=504)
        check(call(port, data=a)["choices"][0] == choices[0], "failed to recover")
        if managed:
            with ThreadPoolExecutor(max_workers=3) as pool:
                batch = list(pool.map(lambda body: call(port, data=body)["choices"][0], (a, b, a)))
            check(batch == choices, "concurrent results diverged")
        status = wait_state(port, busy=False)
        expected = 9 if managed else 6
        check(status["loads"] == 1 and status["attempts"] == expected, f"load or attempt count {status}")
    generations = [e for e in events if e["event"] == "generation"]
    outcomes = ["ok", "ok", "ok", "invalid_input", "timeout", "ok"]
    if managed:
        outcomes.extend(["ok"] * 3)
        check(all(e["queue_us"] >= 0 for e in generations), "missing wait metric")
    check([e["status"] for e in generations] == outcomes, "event order")
    # A fresh process must reject a revoked signer or damaged signature.
    (tmp / "offline-pkg").rename(pkg)
    (tmp / "offline").rename(key)
    if managed:
        check(command("trust-status", store)["highest"] == 7, "release not committed")
        command("trust-revoke", store, manifest["key_id"])
    else:
        (pkg / "manifest.sig").write_bytes(bytes(64))
    with server(*args) as (failed_port, failed_events, _):
        failed_state = wait_state(failed_port, "failed")
        call(failed_port, data=a, status=503)
        check(not failed_state["loads"] and not failed_state["attempts"], "invalid release accepted")
    check(failed_events[-1]["attempts"] == 0, "unexpected generation")
    print(json.dumps({"ready_ms": ready_ms, "state": status, "events": events,
                      ("revoked_key" if managed else "invalid_signature"): failed_state,
                      "answer_sha256": hashlib.sha256(choices[0]["message"]["content"].encode()).hexdigest()},
                     indent=2))


def failed(build, root):
    scratch = root / "scratch"
    scratch.mkdir(mode=0o700)
    binary = build / "modelshield-server"
    for bad in (["--probe", "unknown", "1"], ["--probe", "ready", "0"],
                ["absent", "--queue-limit", "3"], ["absent", "--listen", "public"]):
        check(subprocess.run([binary, *bad], capture_output=True).returncode == 2, "invalid option")
    with server(binary, root / "absent", "--public-key", root / "absent.pub",
                "--data-key", root / "data.key", "--scratch", scratch, "--model-id", "demo",
                "--model-version", "v1", "--port", "0") as (port, events, _):
        check(wait_state(port, "failed")["loads"] == 0, "failure")
        for kind, code in (("live", 0), ("ready", 1)):
            check(subprocess.run([binary, "--probe", kind, str(port)], timeout=5).returncode == code,
                  "probe did not distinguish failed startup from liveness")
        call(port, "/healthz")
        call(port, data=SAMPLE, status=503)
    check(events[-1]["attempts"] == 0, "generated without verified model")


if __name__ == "__main__":
    case, target = sys.argv[1], Path(sys.argv[2])
    if case == "dual":
        dual(target)
    elif case in ("real", "managed", "parallel", "failed"):
        with tempfile.TemporaryDirectory() as temp:
            if case in ("real", "managed", "parallel"):
                subprocess.run([sys.executable, "-I", ROOT / "tools/prepare_inference.py",
                                "--model", "--check"], stdout=subprocess.DEVNULL, check=True)
                protected(target, Path(sys.argv[3]), Path(temp), case != "real", case == "parallel")
            else:
                failed(target, Path(temp))
    else:
        test_fixture(target, case)
