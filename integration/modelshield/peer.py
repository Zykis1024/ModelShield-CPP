"""Temporary network peer. Input is an ephemeral API key on stdin, output contains no text."""

import hashlib
import http.client
import json
import sys
import time
import uuid

CHAT = "/v1/chat/completions"
SHORT = "Write one paragraph about how rain forms."
MODEL = "modelshield-local"
key, valid, pairs = json.load(sys.stdin)
rows = []


def check(condition, what):
    if not condition:
        raise RuntimeError(what)


def connect(via):
    return http.client.HTTPConnection(
        "gateway" if via else "modelshield", 8000 if via else 8080, timeout=24
    )


def get(via, path):
    client = connect(via)
    try:
        client.request("GET", path)
        res = client.getresponse()
        body = res.read()
        return res.status, body.decode() if path == "/metrics" else json.loads(body)
    finally:
        client.close()


def ready(wanted, busy=False):
    end = time.monotonic() + 90
    while time.monotonic() < end:
        try:
            code, state = get(False, "/readyz")
            if (
                state["status"] == wanted
                and state["busy"] == busy
                and get(True, "/health")[0] == 200
            ):
                check(code == (200 if wanted == "ready" else 503), "readiness mismatch")
                return state
            if state["status"] == "failed" and wanted == "ready":
                raise RuntimeError("load failed")
        except OSError:
            pass
        time.sleep(0.01)
    raise TimeoutError("readiness")


def send(client, via, text, auth=True, **options):
    body = {
        "model": MODEL,
        "messages": [{"role": "user", "content": text}],
        "stream": False,
        "max_tokens": 16,
    }
    body.update(options)
    headers = {
        "Content-Type": "application/json",
        "X-Request-ID": "external-id" if via else "direct-" + uuid.uuid4().hex,
    }
    if auth and via:
        headers["Authorization"] = "Bearer " + key
    client.request("POST", CHAT, json.dumps(body).encode(), headers)
    return headers["X-Request-ID"]


def ask(case, expected=200, text=SHORT, via=True, **options):
    client = connect(via)
    try:
        t = time.perf_counter()
        sent = send(client, via, text, **options)
        res = client.getresponse()
        raw = res.read()
        elapsed = round(1000 * (time.perf_counter() - t), 4)
        rid = res.getheader("X-Request-ID")
        check(res.status == expected, f"{case}: expected {expected}, got {res.status}")
        check(rid == (str(uuid.UUID(rid)) if via else sent), "correlation")
        data = json.loads(raw)
        row = {
            "case": case,
            "via": "gateway" if via else "direct",
            "request_id": rid,
            "status": res.status,
            "ms": elapsed,
        }
        if expected == 200:
            (choice,) = data["choices"]
            text = choice["message"]["content"]
            check(
                text and data["model"] == options.get("model", MODEL), "invalid reply"
            )
            row.update(
                finish=choice["finish_reason"],
                digest=hashlib.sha256(text.encode()).hexdigest(),
            )
        else:
            row.update(error=data["error"]["code"])
        rows.append(row)
        return row
    finally:
        client.close()


def run():
    wanted = "ready" if valid else "failed"
    start = ready(wanted)
    check(start["loads"] == int(valid) and not start["attempts"], "initial counters")
    if not valid:
        check(
            ask("bad_signature", 503)["error"] == "model_not_ready", "wrong rejection"
        )
        return ready(wanted)
    ask("unauthorized", 401, auth=False)
    ask("input_blocked", 403, text="[DEMO_BLOCK]")
    ask("stream", 422, stream=True)
    check(ready(wanted)["attempts"] == 0, "rejected input reached inference")
    check(
        ask("context", 422, text=" a" * 1200)["error"] == "invalid_request", "context"
    )
    check(
        ask("stop", text="请只回答一个数字，二加二等于几？")["finish"] == "stop", "stop"
    )
    ask("mask", text="Please do not repeat demo@example.com")
    # Occupy the only slot, verify that a second request is rejected, then disconnect.
    client = connect(True)
    try:
        send(client, True, " hello" * 400 + " " + SHORT, max_tokens=128)
        ready(wanted, True)
        check(ask("busy", 503)["error"] == "model_busy", "busy")
    finally:
        client.close()
    ready(wanted)
    check(ask("recovered")["finish"] == "length", "recovery")
    for index in range(-2, pairs):
        case = f"pair-{index}" if index >= 0 else f"warmup{index}"
        order = (False, True) if index % 2 == 0 else (True, False)
        a, b = (ask(case, via=via) for via in order)
        check(
            a["digest"] == b["digest"] and a["finish"] == b["finish"] == "length",
            "parity",
        )
    end = ready(wanted)
    check(
        end["attempts"] == 5 + 2 * (pairs + 2) and end["loads"] == 1,
        "load or attempt count",
    )
    return end


final = run()
metrics_status, metrics = get(True, "/metrics")
check(
    metrics_status == 200 and "securellm_llm_calls" not in metrics,
    "unexpected provider",
)
counts = {
    line.split('"')[1]: int(line.split()[-1])
    for line in metrics.splitlines()
    if line.startswith("securellm_local_inference_total{")
}
check(counts.get("model_busy" if valid else "model_not_ready") == 1, "metrics")
print(json.dumps({"requests": rows, "final": final, "counters": counts}))
