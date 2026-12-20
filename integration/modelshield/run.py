"""Run an isolated, CPU-only two-repository acceptance test against the delivered image."""

import argparse
import hashlib
import http.client
import json
import os
import platform
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tools"))
from release import capture, check, digest, verify
import runtime_policy


def inspect(cid):
    return json.loads(capture("docker", "inspect", cid))[0]


def check_default(port, token):
    # Exercise the published edge separately from the private paired benchmark.
    deadline = time.monotonic() + 45
    while True:
        client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            client.request("GET", "/health")
            if json.loads(client.getresponse().read()) == {"status": "ok"}:
                break
        except OSError:
            pass
        finally:
            client.close()
        check(time.monotonic() < deadline, "gateway startup timed out")
        time.sleep(0.1)
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        client.request(
            "POST",
            "/v1/chat/completions",
            json.dumps({"messages": [{"role": "user", "content": "hello"}]}),
            {"Content-Type": "application/json", "Authorization": "Bearer " + token},
        )
        response = client.getresponse()
        check(
            response.status == 200 and json.loads(response.read())["model"] == "mock",
            "default routing changed",
        )
        return response.getheader("X-Request-ID")
    finally:
        client.close()


def logs(cid):
    raw = capture("docker", "logs", cid)
    check(
        not any(
            s in raw for s in ("demo@example.com", "rain forms", "Bearer ", "data.key")
        ),
        "sensitive log",
    )
    return [json.loads(line) for line in raw.splitlines() if line.startswith("{")]


def correlate(result, gateway, service, valid):
    events = [e for e in gateway if e["event_type"] == "local_inference"]
    calls = {e["request_id"]: e for e in events}
    generations = [e for e in service if e["event"] == "generation"]
    engine = {e["request_id"]: e for e in generations}
    check(
        len(calls) == len(events)
        and len(engine) == len(generations)
        and len(engine) == result["final"]["attempts"],
        "duplicate or missing events",
    )
    for row in result["requests"]:
        rid = row["request_id"]
        rejected = row["case"] in ("unauthorized", "input_blocked", "stream")
        admitted = not rejected and row["case"] not in ("busy", "bad_signature")
        check((rid in engine) == admitted, "model admission mismatch")
        if admitted:
            check(
                engine[rid]["status"]
                == ("invalid_input" if row["case"] == "context" else "ok"),
                "generation mismatch",
            )
            row["occupied_ms"] = engine[rid]["elapsed_ms"]
        if row["via"] == "direct":
            continue
        chain = [e for e in gateway if e["request_id"] == rid]
        check(
            chain[-1]["event_type"] == "request_completed"
            and chain[-1]["status_code"] == row["status"],
            "missing completion",
        )
        check((rid in calls) == (not rejected), "unexpected local call")
        if rid in calls:
            check(
                calls[rid]["outcome"] == row.get("finish", row.get("error"))
                and calls[rid]["model_version"] == "v1",
                "wrong gateway outcome",
            )
            row["upstream_ms"] = calls[rid]["duration_ms"]
        if row["case"] == "mask":
            check(
                any(e["stage"] == "INPUT" and e["action"] == "MASK" for e in chain),
                "mask",
            )
        if row["status"] == 200:
            check(any(e["stage"] == "OUTPUT" for e in chain), "output check missing")
    check(len(calls) == sum(result["counters"].values()), "counter mismatch")
    if valid:
        (cancelled,) = [rid for rid, e in engine.items() if e["status"] == "cancelled"]
        check(
            calls[cancelled]["outcome"] == "client_disconnected",
            "cancellation not propagated",
        )
        result["disconnect"] = {
            "request_id": cancelled,
            "occupied_ms": engine[cancelled]["elapsed_ms"],
        }
    result["gateway_calls"] = len(calls)
    result["generated"] = sum(e["status"] == "ok" for e in engine.values())



# Run only in the private network peer. Pass the ephemeral credential over stdin.
PROBE = r"""
import http.client, json, sys, time
phase, key = json.load(sys.stdin)

def request(edge, path, body=None):
    c = http.client.HTTPConnection("gateway" if edge else "modelshield",
                                   8000 if edge else 8080, timeout=3)
    try:
        headers = {"Content-Type": "application/json"}
        if edge and body:
            headers["Authorization"] = "Bearer " + key
        c.request("POST" if body else "GET", path, body, headers)
        res = c.getresponse()
        raw = res.read()
        return res.status, raw.decode() if path == "/metrics" else json.loads(raw)
    finally:
        c.close()

def expect(ok):
    if not ok:
        raise RuntimeError("runtime drill failed: " + phase)

reason = {"before":"verified", "drift":"cpu", "restored":"cpu", "offline":"unreachable"}[phase]
end = time.monotonic() + 10
while True:
    code, metrics = request(True, "/metrics")
    expect(code == 200)
    if 'securellm_runtime_state{reason="' + reason + '"} 1' in metrics.splitlines():
        break
    expect(time.monotonic() < end)
    time.sleep(.2)
result = dict(metric=reason)
if phase != "offline":
    code, state = request(False, "/runtimez")
    expect(code == 200 and request(False, "/healthz") == (200, {"status":"live"}))
    result.update(state=state, live=200)
    code, ready = request(False, "/readyz")
    result.update(ready=code, attempts=ready["attempts"])
    if phase != "before":
        body = json.dumps(dict(model="modelshield-local", max_tokens=1,
                              messages=[dict(role="user",content="hello")]))
        for edge, route in [(False,"direct"), (True,"gateway")]:
            status, denial = request(edge, "/v1/chat/completions", body)
            expect(status == 503 and denial["error"]["code"] == "runtime_untrusted")
            result[route] = status
        expect(request(False,"/readyz")[1] == ready)
else:
    expect(request(True, "/health")[0] == 200)
print(json.dumps(result))
"""


def drill(ms, gw, network, tag, token, confined, compose, port):
    def probe(phase):
        raw = subprocess.check_output(
            [*confined, "-i", "--network", network, tag, "python", "-I", "-c", PROBE],
            input=json.dumps([phase, token]), text=True, timeout=25,
        )
        return json.loads(raw)

    # Scope the mutation to the disposable, identity-checked Compose container.
    before = probe("before")
    capture("docker", "update", "--cpus", "1", ms)
    try:
        drift = probe("drift")
    finally:
        capture("docker", "update", "--cpus", "2", ms)
    runtime_policy.inspect_container(inspect(ms))
    restored = probe("restored")
    compose("stop", "modelshield")
    offline = probe("offline")
    check(check_default(port, token), "mock route lost during outage")
    denials = [e for e in logs(gw) if e.get("event_type") == "local_inference"
               and e["outcome"] == "runtime_untrusted"]
    check(len(denials) == len({e["request_id"] for e in denials}) == 2, "denial audit")
    return dict(before=before, drift=drift, restored=restored, offline=offline,
                audited=len(denials), mock=200)



def exercise(dist, gateway, image, tag, work, pairs):
    lock = json.loads((ROOT / "inference/lock.json").read_text())["model"]
    weights = ROOT / "models" / lock["filename"]
    check(digest(weights) == lock["sha256"], "unexpected weights")
    uid, gid = os.getuid(), os.getgid()
    check(uid != 0, "run as non-root")
    project = "msgw" + secrets.token_hex(6)
    confined = [
        "docker",
        "run",
        "--rm",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
    ]

    def cli(*args):
        return json.loads(
            capture(
                *confined,
                "--network=none",
                "--user",
                f"{uid}:{gid}",
                "-v",
                f"{work}:/work",
                "-v",
                f"{weights}:/weights:ro",
                "-v",
                f"{dist}/bin/modelshield-cli:/bin/publish:ro",
                "--entrypoint",
                "/bin/publish",
                image["image_tag"],
                *args,
            )
        )

    cli("keygen", "/work/keys")
    cli("data-keygen", "/work/data.key")
    package = cli(
        "pack-sealed",
        "/weights",
        "/work/pkg",
        "demo",
        "v1",
        "/work/keys/publisher.pem",
        "/work/data.key",
    )
    (work / "keys/publisher.pem").unlink()
    token = secrets.token_urlsafe(32)
    registry = json.dumps({"local-probe": hashlib.sha256(token.encode()).hexdigest()})
    env = dict(
        os.environ,
        MS_MODEL_ID="demo",
        MS_MODEL_VERSION="v1",
        MS_IMAGE=image["image_tag"],
        MS_UID=str(uid),
        MS_GID=str(gid),
        MS_PACKAGE=str(work / "pkg"),
        MS_DATA_KEY=str(work / "data.key"),
        MS_PUBLIC_KEY=str(work / "keys/publisher.pub.pem"),
        MS_PAYLOAD_SHA256=package["sha256"],
        GATEWAY_IMAGE=tag,
        SECURELLM_API_KEY_DIGESTS=registry,
    )

    def compose(*args):
        return subprocess.check_output(
            [
                "docker",
                "compose",
                "-p",
                project,
                "-f",
                dist / "compose.yaml",
                "-f",
                gateway / "deploy/modelshield/compose.yaml",
                *args,
            ],
            text=True,
            env=env,
            timeout=120,
        ).strip()

    def scenario(valid):
        try:
            compose("up", "-d", "--no-build")
            gw = compose("ps", "-aq", "gateway")
            ms = compose("ps", "-aq", "modelshield")
            front, back = inspect(gw), inspect(ms)
            runtime_policy.inspect_container(back)
            (network,) = back["NetworkSettings"]["Networks"]
            (port,) = front["HostConfig"]["PortBindings"]["8000/tcp"]
            check(
                network in front["NetworkSettings"]["Networks"]
                and inspect(network)["Internal"]
                and not back["HostConfig"]["PortBindings"]
                and port["HostIp"] == "127.0.0.1"
                and not front["HostConfig"]["Binds"]
                and front["Image"] == inspect(tag)["Id"]
                and back["Image"] == inspect(image["image_tag"])["Id"],
                "deployment mismatch",
            )
            publication = compose("port", "gateway", "8000")
            check(publication.startswith("127.0.0.1:"), "edge is not loopback")
            control = check_default(int(publication.split(":")[1]), token)
            peer = [
                *confined,
                "-i",
                "--network",
                network,
                "-v",
                f"{HERE}/peer.py:/peer.py:ro",
                tag,
                "python",
                "-I",
                "/peer.py",
            ]
            result = json.loads(
                subprocess.check_output(
                    peer,
                    input=json.dumps([token, valid, pairs]),
                    text=True,
                    timeout=1200,
                )
            )
            benchmark_log = logs(gw)
            if valid:
                result["watch"] = drill(ms, gw, network, tag, token, confined, compose,
                                        int(publication.split(":")[1]))
            compose("stop")
            check(
                all(inspect(c)["State"]["ExitCode"] == 0 for c in (gw, ms)),
                "unclean shutdown",
            )
            gateway_log, model_log = logs(gw), logs(ms)
            check(
                control
                and not any(row.get("request_id") == control for row in model_log)
                and not any(
                    row.get("request_id") == control and row["stage"] == "MODEL"
                    for row in gateway_log
                ),
                "mock was forwarded",
            )
            result["mock_control"] = control
            result["isolation"] = runtime_policy.checkpoints(model_log)
            result["transitions"] = [e for e in model_log if e.get("event") == "runtime_watch"]
            correlate(result, benchmark_log, model_log, valid)
            return result
        finally:
            compose("down", "--timeout", "45")

    evidence = {
        "model_sha256": lock["sha256"],
        "manifest_sha256": digest(work / "pkg/manifest.json"),
        "payload_sha256": package["sha256"],
        "valid": scenario(True),
    }
    (work / "pkg/manifest.sig").write_bytes(bytes(64))
    evidence["invalid"] = scenario(False)
    runtime_policy.continuous(dict(evidence, pairs=pairs))
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateway", type=Path, required=True)
    parser.add_argument("--dist", type=Path, default=ROOT / "dist")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--pairs", type=int, default=30, choices=range(1, 85))
    args = parser.parse_args()
    gateway, dist = args.gateway.resolve(), args.dist.resolve()
    check(not args.output.exists(), "choose a new output directory")
    image = verify(dist)
    check(image["tested"], "use a tested candidate")
    check(
        not capture("git", "-C", gateway, "status", "--porcelain"),
        "gateway checkout dirty",
    )
    revision = capture("git", "-C", gateway, "rev-parse", "HEAD")
    tag = "securellm-gateway:modelshield-" + revision[:12]
    subprocess.run(
        [
            "docker",
            "build",
            "--target",
            "native",
            "-t",
            tag,
            "--label",
            "org.opencontainers.image.revision=" + revision,
            gateway,
        ],
        check=True,
    )
    capture("docker", "image", "load", "-i", dist / "runtime.tar")
    result = {
        "schema": 1,
        "http": "v1",
        "host": platform.machine(),
        "docker": capture("docker", "version", "--format", "{{.Server.Version}}"),
        "compose": capture("docker", "compose", "version", "--short"),
        "model_version": "v1",
        "threads": 2,
        "max_tokens": 16,
        "gateway_mode": "native",
        "gateway_revision": revision,
        "gateway_image": inspect(tag)["Id"],
        "modelshield_revision": image["revision"],
        "modelshield_version": image["version"],
        "modelshield_image": inspect(image["image_tag"])["Id"],
        "config_digest": image["config_digest"],
        "architecture": image["architecture"],
        "runtime_sha256": digest(dist / "runtime.tar"),
        "pairs": args.pairs,
        "binaryguard": "pending",
    }
    (ROOT / "build").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as work:
        result.update(exercise(dist, gateway, image, tag, Path(work), args.pairs))
    check(
        revision == capture("git", "-C", gateway, "rev-parse", "HEAD")
        and not capture("git", "-C", gateway, "status", "--porcelain"),
        "gateway source changed",
    )
    args.output.parent.mkdir(exist_ok=True, parents=True)
    result["harness"] = {p.name: digest(p) for p in (HERE / "peer.py", HERE / "run.py")}
    with args.output.open("x") as out:
        json.dump(result, out, indent=2)
        out.write("\n")
    print("Verified", revision, args.pairs, "pairs")


if __name__ == "__main__":
    main()
