"""Exercise the actual release CLI, Compose file and server from a separate network peer."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from release import capture, check, verify
import runtime_policy

# No mounts or credentials on the peer. Never log the model's response.
PEER = """
import hashlib, http.client, json, sys, time
def request(path, payload=None):
    client = http.client.HTTPConnection("modelshield", 8080, timeout=60)
    try:
        client.request("GET" if payload is None else "POST", path, payload,
                       {"Content-Type":"application/json","X-Request-ID":"compose-test"})
        res = client.getresponse()
        return res.status, json.loads(res.read())
    finally:
        client.close()
deadline = time.monotonic() + 90
while True:
    try:
        status, state = request("/readyz")
        if state["status"] in ("ready", "failed"):
            break
    except OSError:
        pass
    if time.monotonic() > deadline:
        raise TimeoutError("service did not reach a terminal state")
    time.sleep(.25)
live = request("/healthz")
body = json.dumps(dict(model="modelshield-local", max_tokens=4, stream=False,
                  messages=[dict(role="user", content="Write one paragraph about how rain forms.")]))
code, answer = request("/v1/chat/completions", body)
if code == 200:
    text = answer["choices"][0]["message"]["content"]
    result = hashlib.sha256(text.encode()).hexdigest() if text else None
else:
    result = answer["error"]["code"]
print(json.dumps(dict(live=live, ready=status, http=code, result=result, state=request("/readyz")[1])))
"""


def exercise(out, work, image):
    project = "ms8" + secrets.token_hex(6)
    uid, gid = os.getuid(), os.getgid()
    check(uid != 0, "run as an unprivileged Docker user")
    user = f"{uid}:{gid}"
    tool = image["image_tag"] + "-builder"
    restricted = ["docker", "run", "--rm", "--user", user, "--read-only",
                  "--cap-drop=ALL", "--security-opt=no-new-privileges"]
    lock = json.loads((ROOT / "inference/lock.json").read_text())
    weights = ROOT / "models" / lock["model"]["filename"]
    subprocess.run([sys.executable, "-I", ROOT / "tools/prepare_inference.py", "--model", "--check"],
                   check=True)

    def cli(*args):
        return json.loads(capture(*restricted, "--network=none", "-v", f"{work}:/work",
                                  "-v", f"{weights}:/weights:ro", tool, "/dist/bin/modelshield-cli", *args))

    refused = subprocess.run([*restricted, "--network=none", "--ulimit", "memlock=0:0",
                              "-v", f"{work}:/work", tool, "/dist/bin/modelshield-cli",
                              "data-keygen", "/work/denied.key"], capture_output=True, timeout=30)
    check(refused.returncode == 1 and refused.stderr.strip() == b"modelshield: key_memory_failed"
          and not (work / "denied.key").exists(), "unlocked data key")
    cli("keygen", "/work/keys")
    cli("data-keygen", "/work/data.key")
    sealed = cli("pack-sealed", "/weights", "/work/pkg", "demo", "v1",
                 "/work/keys/publisher.pem", "/work/data.key")
    (work / "keys/publisher.pem").unlink()
    check(sealed == cli("verify-sealed", "/work/pkg", "/work/keys/publisher.pub.pem",
                        "/work/data.key", "demo", "v1"), "release CLI mismatch")
    env = dict(os.environ, MS_UID=str(uid), MS_GID=str(gid), MS_IMAGE=image["image_tag"],
               MS_MODEL_ID="demo", MS_MODEL_VERSION="v1", MS_PAYLOAD_SHA256=sealed["sha256"],
               MS_PACKAGE=str(work / "pkg"), MS_PUBLIC_KEY=str(work / "keys/publisher.pub.pem"),
               MS_DATA_KEY=str(work / "data.key"))

    overlay = work / "observe.yaml"
    overlay.write_text('services:\n  modelshield:\n    environment:\n      MODELSHIELD_OBSERVE_LIBRARIES: "1"\n')

    def compose(*args):
        cmd = ["docker", "compose", "-p", project, "-f", out / "compose.yaml", "-f", overlay, *args]
        return subprocess.check_output(cmd, env=env, text=True, timeout=120).strip()

    def inspect(cid):
        return json.loads(capture("docker", "inspect", cid))[0]

    def scenario(name):
        valid = name == "valid"
        print("Container test:", name, flush=True)
        try:
            compose("up", "-d", "--no-build")
            cid = compose("ps", "-aq", "modelshield")
            info = inspect(cid)
            if info["State"]["Status"] == "exited":
                raise ValueError("server refused container policy")
            runtime_policy.inspect_container(info)
            host = info["HostConfig"]
            check(info["Image"] == image["local_image_id"] and info["Config"]["User"] == user
                  and host["ReadonlyRootfs"] and "ALL" in host["CapDrop"]
                  and any(s.startswith("no-new-privileges") for s in host["SecurityOpt"])
                  and not host["PortBindings"] and not host["Privileged"], "runtime policy mismatch")
            mounts = {m["Destination"]: m["RW"] for m in info["Mounts"] if m["Type"] == "bind"}
            check(mounts == {"/model": False, "/trust/publisher.pub.pem": False, "/keys/data.key": False}
                  and "noexec" in host["Tmpfs"]["/scratch"], "unexpected mount permissions")
            network, = info["NetworkSettings"]["Networks"]
            check(json.loads(capture("docker", "network", "inspect", network))[0]["Internal"],
                  "expected an internal network")
            row = json.loads(capture(*restricted, "--network", network, tool, "python3", "-I", "-c", PEER))
            state = row["state"]
            check(row["live"] == [200, {"status": "live"}] and not state["busy"]
                  and state["loads"] == state["attempts"] == int(valid), "load accounting failed")
            check(row["ready"] == row["http"] == (200 if valid else 503)
                  and state["status"] == ("ready" if valid else "failed")
                  and (bool(row["result"]) if valid else row["result"] == "model_not_ready"),
                  "wrong HTTP outcome")
            for kind, expected in (("live", 0), ("ready", 0 if valid else 1)):
                result = subprocess.run(["docker", "exec", cid, "/bin/modelshield-server",
                                         "--probe", kind, "8080"], timeout=10)
                check(result.returncode == expected, "probe exit status mismatch")
            if valid:
                until = time.monotonic() + 30
                while inspect(cid)["State"]["Health"]["Status"] != "healthy":
                    check(time.monotonic() < until, "Docker health check failed")
                    time.sleep(.5)
            compose("stop")
            after = inspect(cid)["State"]
            log = capture("docker", "logs", cid)
            check(after["ExitCode"] == 0 and not after["OOMKilled"] and
                  json.loads(log.splitlines()[-1]) == {"event": "stopped", "loads": int(valid),
                                                      "attempts": int(valid)}, "unclean shutdown")
            check(not any(t in log for t in ("rain forms", "data.key", "publisher.pem")), "sensitive log")
            events = [json.loads(line) for line in log.splitlines() if line.startswith("{")]
            row["isolation"] = runtime_policy.checkpoints(events)
            watch = [e for e in events if e.get("event") == "runtime_watch"]
            check(watch == [dict(event="runtime_watch", status="verified", checks=1, reason="none")],
                  "missing initial runtime verification or unexpected quarantine")
            row["snapshots"] = [e for e in events if e.get("event") == "library_snapshot"]
            row["exit"] = after["ExitCode"]
            return row
        finally:
            compose("down", "--timeout", "45")

    # More restrictive settings require a reviewed profile, too. Never relax
    # isolation in a refusal test. Failure must precede binding or model access.
    refusals = {"memlock": "key_memory_failed"}
    try:
        for option, (value, reason) in runtime_policy.NEGATIVE.items():
            test = work / "refusal.yaml"
            test.write_text(f"services:\n  modelshield:\n    {option}: {value}\n")
            result = subprocess.run(
                ["docker", "compose", "-p", project, "-f", out / "compose.yaml", "-f", test,
                 "run", "--rm", "--no-deps", "-T", "modelshield"],
                env=env, capture_output=True, text=True, timeout=45)
            check(result.returncode == 78 and not result.stdout.strip()
                  and "isolation_failed " + reason in result.stderr.splitlines(),
                  "isolation refusal failed: " + option)
            refusals[option] = reason
    finally:
        compose("down", "--timeout", "45")

    cases = {"valid": scenario("valid")}
    sig = work / "pkg/manifest.sig"
    original = sig.read_bytes()
    sig.write_bytes(bytes(len(original)))
    cases["bad_signature"] = scenario("bad_signature")
    sig.write_bytes(original)
    env["MS_PAYLOAD_SHA256"] = "0"*64
    cases["wrong_pin"] = scenario("wrong_pin")
    env["MS_PAYLOAD_SHA256"] = sealed["sha256"]
    (work / "data.key").chmod(0o640)
    cases["key_permissions"] = scenario("key_permissions")
    return dict(revision=image["revision"], architecture=image["architecture"],
                config_digest=image["config_digest"], model_sha256=lock["model"]["sha256"],
                cases=cases, refusals=refusals)


if __name__ == "__main__":
    dest = Path(sys.argv[1]).resolve()
    release = verify(dest)
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as tmp:
        result = exercise(dest, Path(tmp), release)
    (dest / "acceptance.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))
