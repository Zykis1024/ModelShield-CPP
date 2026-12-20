"""Single-host rolling deployment. All mutating commands run outside the gateway."""

import copy
import hashlib
import http.client
import json
import os
import re
import secrets
import shutil
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor

from run import ROOT, capture, check, digest, inspect, logs, runtime_policy

SLOTS = {"a": "modelshield", "b": "modelshield-b", "c": "modelshield-c"}
PIN = "X-ModelShield-Manifest"
CHAT = "/v1/chat/completions"

# Execute on the private network. Never print generated text or pass a bearer token.
PROBE = r"""
import http.client, json, sys, time
host, expected, mode = sys.argv[1:]

def ask(path, pin=None):
    client = http.client.HTTPConnection(host, 8080, timeout=8)
    try:
        if pin is None:
            client.request("GET", path)
        else:
            body = dict(model="modelshield-local", max_tokens=4,
                        messages=[dict(role="user", content="Write one paragraph about rain.")])
            client.request("POST", path, json.dumps(body),
                           {"Content-Type":"application/json", "X-ModelShield-Manifest":pin})
        response = client.getresponse()
        return response.status, json.loads(response.read()), response.getheader("X-ModelShield-Manifest")
    finally:
        client.close()

end = time.monotonic() + (10 if mode in ("busy", "idle") else 90)
while time.monotonic() < end:
    try:
        code, ready, _ = ask("/readyz")
        if mode == "busy" and ready["busy"]:
            print("busy")
            sys.exit(0)
        if mode == "failed" and ready["status"] == "failed" and code == 503:
            if ready["attempts"] or ready["loads"] or ask("/releasez")[0] != 503:
                raise RuntimeError("failed replica admitted")
            print("failed")
            sys.exit(0)
        runtime = ask("/runtimez")[1]
        if mode == "drift" and runtime["reason"] == "cpu" and code == 503:
            if ask("/releasez")[0] != 503:
                raise RuntimeError("quarantined replica admitted")
            print("drift")
            sys.exit(0)
        if mode == "idle" and not ready["busy"]:
            print("idle")
            sys.exit(0)
        if mode == "verify" and ready["status"] == "failed":
            raise RuntimeError("replica failed")
        if mode == "verify" and code == 200 and not ready["busy"] and runtime["checks"] >= 2:
            release = ask("/releasez")
            if (runtime["status"] != "verified" or release[0] != 200
                    or release[1]["manifest"] != expected):
                raise RuntimeError("wrong release")
            chat = "/v1/chat/completions"
            bad = ask(chat, "0" * 64)
            if bad[0] != 503 or bad[1]["error"]["code"] != "runtime_untrusted":
                raise RuntimeError("missing manifest fence")
            result = ask(chat, expected)
            if result[0] != 200 or not result[1]["choices"] or result[2] != expected:
                raise RuntimeError("canary failed")
            print("verify")
            sys.exit(0)
    except OSError:
        pass
    time.sleep(.08)
raise TimeoutError(mode)
"""


class Fleet:
    """One trusted control process per Compose project. No Docker socket in a service."""

    def __init__(self, dist, gateway, image, tag, root, token, model="demo"):
        self.dist, self.root = dist, root
        self.gateway = gateway / "deploy/modelshield"
        self.image, self.tag = image, tag
        self.project = "msroll" + secrets.token_hex(6)
        self.uid = os.getuid()
        self.gid = os.getgid()
        check(self.uid and self.gid, "non-root controller required")
        self.model = model
        self.token = token
        self.auth = root / "authority"
        self.layout = root / "replicas.json"
        self.env = dict(os.environ, MS_MODEL_ID=model, MS_MODEL_VERSION="pool",
                        MS_UID=str(self.uid), MS_GID=str(self.gid), MS_IMAGE=image,
                        MS_AUTHORITY=str(self.auth), GATEWAY_IMAGE=tag,
                        SECURELLM_API_KEY_DIGESTS=json.dumps({
                            "rollout": hashlib.sha256(token.encode()).hexdigest()}))

    def cli(self, *args, refuse=None, weights=None):
        mounts = ["-v", f"{self.root}:/work", "-v",
                  f"{self.dist}/bin/modelshield-cli:/bin/publish:ro"]
        if weights:
            mounts.extend(["-v", f"{weights}:/weights:ro"])
        result = subprocess.run([
            "docker", "run", "--rm", "--network=none", "--cap-drop=ALL", "--read-only",
            "--security-opt=no-new-privileges", "--user", f"{self.uid}:{self.gid}",
            "--tmpfs", f"/scratch:rw,noexec,nosuid,nodev,size=544m,mode=0700,uid={self.uid},gid={self.gid}",
            *mounts, "--entrypoint", "/bin/publish", self.image, *args,
        ], text=True, capture_output=True, timeout=150)
        if refuse:
            check(result.returncode == 1 and result.stderr.strip() == "modelshield: " + refuse
                  and not result.stdout, "unexpected CLI refusal")
            return refuse
        check(result.returncode == 0, "control operation failed: " + args[0])
        return json.loads(result.stdout)

    def admission(self, version, store="authority", pins=(), refuse=None):
        return self.cli("promote" if pins else "admit", "/work/" + version,
                        "/work/keys/publisher.pub.pem", "/work/data.key", "/scratch",
                        self.model, version, "/work/" + store, *pins, refuse=refuse)

    def status(self):
        return self.cli("trust-status", "/work/authority")

    def stage(self, version):
        # Snapshot via a single opened inode. A concurrent store change will fail CAS.
        check(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", version), "invalid version")
        base = self.status()
        folder = self.root / ("snapshot-" + version)
        folder.mkdir(mode=0o700)
        shutil.copyfile(self.auth / "trust.state", folder / "trust.state")
        (folder / "trust.state").chmod(0o600)
        copy_state = self.cli("trust-status", "/work/" + folder.name)
        check(copy_state == base, "authority changed while staging")
        pkg = self.admission(version, folder.name)
        manifest = digest(self.root / version / "manifest.json")
        staged = self.cli("trust-status", "/work/" + folder.name)
        check(staged["manifest_sha256"] == manifest and staged["highest"] == pkg["sequence"],
              "candidate differs from the admitted release")
        return dict(version=version, manifest=manifest, sequence=pkg["sequence"],
                    payload=pkg["sha256"], base=base["state_sha256"])

    def configure(self, slots):
        # Derive all security settings from the already audited distribution recipe.
        self.env.update(MS_PACKAGE=str(self.root / slots["a"]["version"]),
                        MS_DATA_KEY=str(self.root / "data.key"),
                        MS_PUBLIC_KEY=str(self.root / "keys/publisher.pub.pem"),
                        MS_PAYLOAD_SHA256=slots["a"]["payload"])
        template = json.loads(subprocess.check_output(
            ["docker", "compose", "-p", self.project, "-f", self.dist / "compose.yaml",
             "config", "--format", "json"], env=self.env, timeout=20))["services"]["modelshield"]
        # Some Compose versions encode the scalar zero as an empty object.
        if template["ulimits"].get("core") == {}:
            template["ulimits"]["core"] = 0
        services = {}
        for slot, host in SLOTS.items():
            release = slots[slot]
            service = copy.deepcopy(template)
            cmd = service["command"]
            cmd[cmd.index("--model-version") + 1] = release["version"]
            cmd[cmd.index("--payload-sha256") + 1] = release["payload"]
            cmd.extend(["--frozen-trust", "/snapshot"])
            for mount in service["volumes"]:
                if mount["target"] == "/model":
                    mount["source"] = str(self.root / release["version"])
            service["volumes"].append(dict(type="bind", target="/snapshot", read_only=True,
                source=str(self.root / ("snapshot-" + release["version"])),
                bind=dict(create_host_path=False)))
            services[host] = service
        self.targets = {k: v["manifest"] for k, v in slots.items()}
        self.layout.write_text(json.dumps(dict(services=services, networks={"backend": {"internal": True}})))

    def compose(self, *args):
        return subprocess.check_output(
            ["docker", "compose", "-p", self.project, "-f", self.layout,
             "-f", self.gateway / "compose.yaml", "-f", self.gateway / "pool.yaml", *args],
            text=True, env=self.env, timeout=150).strip()

    def cid(self, slot):
        cid = self.compose("ps", "-aq", SLOTS.get(slot, slot))
        check(re.fullmatch("[0-9a-f]{64}", cid), "missing replica")
        info = inspect(cid)
        check(info["Config"]["Labels"]["com.docker.compose.project"] == self.project
              and info["Image"] == (self.tag if slot == "gateway" else self.image),
              "unexpected deployment identity")
        return cid

    def probe(self, slot, mode, release=None):
        value = capture("docker", "exec", self.front, "python", "-I", "-c", PROBE, SLOTS[slot],
                        release["manifest"] if release else "-", mode)
        check(value == mode, "replica probe mismatch")
        if mode == "verify":
            cid = self.cid(slot)
            runtime_policy.inspect_container(inspect(cid), frozen=True)
            runtime_policy.checkpoints(logs(cid))

    def promote(self, slot, candidate):
        check(self.targets[slot] == candidate["manifest"], "stale candidate")
        self.probe(slot, "verify", candidate)
        # Full signature, publisher, ciphertext and sequence verification again.
        self.admission(candidate["version"], pins=(candidate["base"], candidate["manifest"]))
        current = self.status()
        check(current["highest"] == candidate["sequence"]
              and current["manifest_sha256"] == candidate["manifest"], "promotion not current")

    def wait_gateway(self):
        # Docker may assign another ephemeral host port on restart.
        address = self.compose("port", "gateway", "8000")
        check(address.startswith("127.0.0.1:"), "gateway publication")
        self.port = int(address.split(":")[-1])
        end = time.monotonic() + 45
        while time.monotonic() < end:
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=2)
            try:
                conn.request("GET", "/health")
                if conn.getresponse().status == 200:
                    return
            except (OSError, http.client.HTTPException):
                pass
            finally:
                conn.close()
            time.sleep(.1)
        raise TimeoutError("gateway unavailable")

    def edge(self, tokens=4):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        try:
            body = dict(model="modelshield-local", max_tokens=tokens,
                        messages=[dict(role="user", content="Write a long story about rain.")])
            conn.request("POST", CHAT, json.dumps(body), {"Content-Type": "application/json",
                         "Authorization": "Bearer " + self.token})
            response = conn.getresponse()
            data = json.loads(response.read())
            check((response.status == 200 and data["choices"][0]["message"]["content"])
                  or (response.status == 503 and data["error"]["code"] == "model_unavailable"),
                  "unexpected gateway response")
            return response.status, response.getheader("X-Request-ID")
        finally:
            conn.close()

    def drain(self, slot, timeout=30):
        # Call after the old release has been removed from admission.
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
            try:
                conn.request("GET", "/metrics")
                response = conn.getresponse()
                lines = response.read().decode().splitlines()
                check(response.status == 200 and "securellm_pool_authority_valid 1" in lines,
                      "no trusted drain telemetry")
                if f'securellm_pool_active{{slot="{slot}"}} 0' in lines:
                    self.probe(slot, "idle")
                    check(time.monotonic() < end, "replica drain timed out")
                    return
            finally:
                conn.close()
            time.sleep(.1)
        raise TimeoutError("replica still leased")

    def recover_crash(self, slot, current):
        # Only replace exited containers. Never blindly restart a busy replica.
        state = inspect(self.cid(slot))["State"]
        check(state["Status"] == "exited" and state["ExitCode"] != 0, "no crash observed")
        self.restore(slot, current)

    def restore(self, slot, current):
        state = self.status()
        check(state["manifest_sha256"] == current["manifest"] == self.targets[slot]
              and state["highest"] == current["sequence"], "stale recovery target")
        self.compose("up", "-d", "--no-deps", "--force-recreate", SLOTS[slot])
        self.probe(slot, "verify", current)
        check(self.status() == state, "authority changed during recovery")


def elapsed(start):
    return max(1, (time.monotonic_ns() - start) // 1_000_000)


def provision(pool):
    root = pool.root
    lock = json.loads((ROOT / "inference/lock.json").read_text())["model"]
    weights = ROOT / "models" / lock["filename"]
    check(digest(weights) == lock["sha256"], "wrong test model")
    pool.cli("keygen", "/work/keys")
    pool.cli("keygen", "/work/admin")
    pool.cli("data-keygen", "/work/data.key")
    pool.cli("trust-init", "/work/authority", pool.model, "lab",
             "/work/keys/publisher.pub.pem", "/work/admin/publisher.pub.pem", "1")
    (root / "admin/publisher.pem").unlink()
    for sequence, version in enumerate(("v1", "v2"), 1):
        pool.cli("pack-release", "/weights", "/work/" + version, pool.model, version,
                 "/work/keys/publisher.pem", "/work/data.key", "lab", str(sequence), weights=weights)
    (root / "keys/publisher.pem").unlink()
    pool.admission("v1")
    pool.env["MS_TRUST_INSTANCE"] = (pool.auth / "trust.state").read_text().split()[1]
    return pool.stage("v1"), pool.stage("v2")


def exercise(dist, gateway, image, tag, root):
    """Faults are restricted to fresh, uniquely named containers in this project."""
    pool = Fleet(dist, gateway, image, tag, root, secrets.token_urlsafe(32))
    old, new = provision(pool)
    slots = {"a": old, "b": old, "c": new}
    pool.configure(slots)
    sig = root / "v2/manifest.sig"
    original = sig.read_bytes()
    sig.write_bytes(bytes(64))
    rows = []
    timings = {}

    def record(event, expected, version, response=None):
        status, rid = response or pool.edge()
        check(status == (503 if not expected else 200), "unexpected availability: " + event)
        matches = [row for row in logs(pool.front) if row.get("request_id") == rid
                   and row.get("event_type") == "local_inference"]
        check(len(matches) == 1 and matches[0]["model_version"] == version, "wrong audit version")
        if expected:
            engine = [e for e in logs(pool.cid(expected)) if e.get("request_id") == rid
                      and e.get("event") == "generation"]
            check(len(engine) == 1 and engine[0]["status"] == "ok", "wrong generation: " + event)
        rows.append(dict(event=event, slot=expected, version=version, http=status))

    try:
        pool.compose("up", "-d", "--no-build")
        pool.front = pool.cid("gateway")
        front = inspect(pool.front)
        binds = [m for m in front["Mounts"] if m["Type"] == "bind"]
        check(front["HostConfig"]["ReadonlyRootfs"] and len(binds) == 1
              and binds[0]["Destination"] == "/authority" and not binds[0]["RW"]
              and all(m["Type"] == "bind" or m["Type"] == "tmpfs" and m["Destination"] == "/tmp"
                      for m in front["Mounts"]), "gateway mount")
        pool.wait_gateway()
        pool.probe("a", "verify", old)
        pool.probe("b", "verify", old)
        pool.probe("c", "failed")
        check(pool.status()["state_sha256"] == new["base"], "bad upgrade changed authority")
        record("bad_signature", "a", "v1")
        record("balance", "b", "v1")

        a = pool.cid("a")
        start = time.monotonic_ns()
        capture("docker", "kill", a)
        response = pool.edge()
        timings["failover"] = elapsed(start)
        record("crash", "b", "v1", response)
        pool.recover_crash("a", old)
        timings["recovery"] = elapsed(start)
        b = pool.cid("b")
        capture("docker", "update", "--cpus", "1", b)
        pool.probe("b", "drift")
        record("quarantine", "a", "v1")

        sig.write_bytes(original)
        pool.compose("up", "-d", "--no-deps", "--force-recreate", SLOTS["c"])
        pool.probe("c", "verify", new)
        record("staged", "a", "v1")
        with ThreadPoolExecutor(max_workers=1) as executor:
            ongoing = executor.submit(pool.edge, 128)
            pool.probe("a", "busy")
            start = time.monotonic_ns()
            pool.promote("c", new)
            timings["promotion"] = elapsed(start)
            record("promoted", "c", "v2")
            start = time.monotonic_ns()
            pool.drain("a")
            pool.drain("b")
            timings["drain"] = elapsed(start)
            record("drained", "a", "v1", ongoing.result(timeout=20))

        rollback = pool.admission("v1", refuse="rollback_denied")
        pool.probe("a", "verify", old)
        capture("docker", "kill", pool.cid("c"))
        record("no_downgrade", "", "unassigned")
        pool.compose("restart", "gateway")
        check(pool.front == pool.cid("gateway"), "unexpected gateway replacement")
        pool.wait_gateway()
        record("restart", "", "unassigned")
        start = time.monotonic_ns()
        pool.recover_crash("c", new)
        response = pool.edge()
        timings["replacement"] = elapsed(start)
        record("recovered", "c", "v2", response)

        for slot in ("a", "b"):
            slots[slot] = new
            pool.configure(slots)
            pool.restore(slot, new)
            record("rolled_" + slot, slot, "v2")
        record("balanced", "c", "v2")
        pool.compose("stop")
        for slot in (*SLOTS, "gateway"):
            state = inspect(pool.cid(slot))["State"]
            check(state["ExitCode"] == 0 and not state["OOMKilled"], "unclean retirement")
        return dict(schema=1, initial=old["manifest"], promoted=new["manifest"],
                    highest=pool.status()["highest"], rollback=rollback,
                    timings_ms=timings, requests=rows)
    finally:
        pool.compose("down", "--timeout", "45")
