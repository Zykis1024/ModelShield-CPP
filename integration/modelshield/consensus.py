"""Two private admission paths backed by three real etcd members."""

import http.client
import json
import secrets
import shutil
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor

import failover
import dataplane
import identity
import workload
from rollout import CHAT, Fleet, SLOTS, elapsed, provision
from run import capture, check, inspect, logs, runtime_policy

ETCD = "gcr.io/etcd-development/etcd@sha256:397189418d1a00e500c0605ad18d1baf3b541a1004d768448c367e48071622e5"
GATES = {"east": "gateway", "west": "gateway-west"}
RESERVE = """
import http.client, json, sys, os
from app.control_tls import client
action, epoch, slot, nonce = sys.argv[1:]
conn = http.client.HTTPSConnection("control-"+os.environ["CONTROL_NODE"],8090,timeout=5,context=client())
conn.request("POST", "/"+action, json.dumps(dict(epoch=int(epoch),slot=slot,nonce=nonce)),
             {"Content-Type":"application/json"})
reply = conn.getresponse()
if reply.status != 200:
    raise RuntimeError("admission unavailable")
print(json.load(reply)["ok"])
"""


class Cluster(Fleet):
    def compose(self, *args):
        return subprocess.check_output(
            ["docker", "compose", "-p", self.project, "-f", self.layout,
             "-f", self.gateway / "consensus.yaml", "-f", self.root / "quota.json", *args],
            text=True, env=self.env, timeout=150).strip()

    def start(self, old, new):
        catalog = self.root / "catalog"
        for release in (old, new):
            source = self.root / ("snapshot-" + release["version"]) / "trust.state"
            folder = catalog / release["manifest"]
            folder.mkdir(parents=True)
            shutil.copy(source, folder / "trust.state")
        for i in range(1, 4):
            (self.root / f"kv{i}").mkdir(mode=0o700)
        self.env.update(MS_CATALOG=str(catalog), MS_KV=str(self.root))
        overlay = dict(services={}, networks={"admission": {"internal": True}})
        for gate in GATES.values():
            overlay["services"][gate] = dict(networks=["admission"], environment={
                "SECURELLM_QUOTA_BACKEND": "redis", "SECURELLM_REDIS_URL": "redis://quota:6379",
                "SECURELLM_QUOTA_NAMESPACE": "acceptance",
            })
        overlay["services"]["quota"] = dict(image=runtime_policy.REDIS, networks=["admission"],
            user="999:1000", read_only=True, cap_drop=["ALL"], mem_limit="192m", pids_limit=64,
            security_opt=["no-new-privileges:true"],
            tmpfs=["/data:rw,nosuid,nodev,size=32m,uid=999,gid=1000"],
            command=["redis-server", "--save", "", "--appendonly", "no", "--protected-mode", "no",
                     "--maxmemory", "96mb", "--maxmemory-policy", "noeviction"],
            healthcheck=dict(test=["CMD", "redis-cli", "ping"], interval="1s", timeout="2s", retries=20))
        (self.root / "quota.json").write_text(json.dumps(overlay))
        self.configure(dict(a=old, b=old, c=new))
        identity.prepare(self)
        identity.bootstrap(self)
        self.compose("up", "-d", "--wait", "quota")
        quota = inspect(self.compose("ps", "-aq", "quota"))
        check(quota["Image"] == inspect(runtime_policy.REDIS)["Id"]
              and set(quota["NetworkSettings"]["Networks"]) == {self.project + "_admission"}
              and not quota["HostConfig"]["PortBindings"] and quota["HostConfig"]["ReadonlyRootfs"],
              "unexpected Redis identity or exposure")
        self.compose("run", "--no-deps", "--rm", "-T", "gateway",
                     "python", "-m", "app.access.shared", "init")
        self.compose("up", "-d", "--no-build")
        self.ids, self.ports = {}, {}
        self.quorum = self.project + "_quorum"
        for name in (*GATES.values(), "control-east", "control-west", "vault-east", "vault-west", "kv1", "kv2", "kv3"):
            cid = self.compose("ps", "-aq", name)
            info = inspect(cid)
            labels = info["Config"]["Labels"]
            member = name.startswith("kv")
            edge = name in GATES.values()
            vault = name.startswith("vault-")
            networks = set(info["NetworkSettings"]["Networks"])
            check((self.project + "_admission" in networks) == edge, "quota isolation")
            check(labels["com.docker.compose.project"] == self.project
                  and labels["com.docker.compose.service"] == name
                  and info["Image"] == (inspect(ETCD)["Id"] if member else self.tag)
                  and info["HostConfig"]["ReadonlyRootfs"]
                  and (self.quorum in networks) == (not edge and not vault), "control identity or isolation")
            label = ("gateway-" + ("east" if name=="gateway" else "west")) if edge else name.replace("control-", "broker-")
            mounts = {m["Destination"]: m["Source"] for m in info["Mounts"] if m["Type"]=="bind" and not m["RW"]}
            expected = {"/identity": str(self.pki / label)}
            if vault:
                check(networks == {self.project + "_keys-" + name.split("-")[1]}, "vault network")
            if not (edge or member or vault):
                expected["/usr/local/bin/etcdctl"] = str(self.pki / "etcdctl")
            check(mounts == expected and not any(m["Type"]=="bind" and m["RW"] and
                  (not member or m["Destination"] != "/data") for m in info["Mounts"]), "credential mount")
            if edge:
                address = self.compose("port", name, "8000")
                check(address.startswith("127.0.0.1:"), "exposed gateway")
                self.ports[name] = int(address.split(":")[-1])
            else:
                check(not info["HostConfig"]["PortBindings"], "exposed control plane")
            self.ids[name] = cid
        self.members = self.membership()
        self.front = self.ids["gateway"]
        self.engines = {k: self.cid(k) for k in SLOTS}
        self.wait_gateway()
        for slot in SLOTS:
            self.probe(slot, "verify", new if slot == "c" else old)

    def probe(self, slot, mode, release=None):
        dataplane.probe(self, slot, mode, release)

    def membership(self):
        end = time.monotonic()+35
        while True:
            try:
                return identity.members(self)
            except (subprocess.CalledProcessError, ValueError, KeyError):
                if time.monotonic() >= end:
                    raise
                time.sleep(.4)

    def control(self, side, *args):
        return identity.operator(self, side, *args)

    def wait_control(self, side, *args):
        end = time.monotonic() + 40
        while time.monotonic() < end:
            try:
                revision = self.control(side, *args)
                if revision:
                    return revision
            except subprocess.CalledProcessError:
                pass
            time.sleep(.25)
        raise TimeoutError("no authority")

    def ticket(self, side, action, epoch, slot, nonce):
        result = capture("docker", "exec", self.ids[GATES[side]], "python", "-c",
                         RESERVE, action, str(epoch), slot, nonce)
        check(result in ("True", "False"), "invalid admission")
        return result == "True"

    def paired_admission(self, first):
        second = "east" if first == "west" else "west"
        key = secrets.token_hex(24)
        accepted, one = self.request(first, key=key)
        duplicate, two = self.request(second, key=key)
        check((accepted, duplicate) == (200, 409) and one and two and one != two,
              "cross-edge duplicate admitted")
        generations = [row for cid in self.engines.values() for row in logs(cid)
                       if row.get("event") == "generation" and row.get("request_id") in (one, two)]
        check(len(generations) == 1 and generations[0]["request_id"] == one
              and generations[0]["status"] == "ok", "quota and inference disagree")
        return [first, accepted, second, duplicate, len(generations)]

    def request(self, side, tokens=4, *, key=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.ports[GATES[side]], timeout=25)
        try:
            body = dict(model="modelshield-local", max_tokens=tokens,
                        messages=[dict(role="user", content="Write a long story about rain.")])
            conn.request("POST", CHAT, json.dumps(body), {"Content-Type": "application/json",
                         "Authorization": "Bearer " + self.token,
                         "Idempotency-Key": key or secrets.token_hex(24)})
            response = conn.getresponse()
            data = json.loads(response.read())
            check((response.status == 200 and data["choices"][0]["message"]["content"])
                  or (key and response.status == 409 and data["error"]["code"] == "duplicate_request")
                  or (response.status == 503 and data["error"]), "unexpected gateway response")
            return response.status, response.getheader("X-Request-ID")
        finally:
            conn.close()


def exercise(dist, gateway, image, tag, root):
    try:
        inspect(ETCD)
    except subprocess.CalledProcessError:
        capture("docker", "pull", ETCD)
    pool = Cluster(dist, gateway, image, tag, root, secrets.token_urlsafe(32))
    old, new = provision(pool)
    requests, decisions, times = [], {}, {}

    def record(side, event, expected, response=None):
        status, rid = response or pool.request(side)
        check(rid and status == (200 if expected in ("v1", "v2") else 503),
              "wrong status for " + event)
        audit, = [entry for entry in logs(pool.ids[GATES[side]])
                  if entry.get("request_id") == rid and entry.get("event_type") == "local_inference"]
        matches = [(slot, entry["status"]) for slot, cid in pool.engines.items()
                   for entry in logs(cid) if entry.get("event") == "generation"
                   and entry.get("request_id") == rid]
        if status == 200:
            check(audit["model_version"] == expected and len(matches) == 1
                  and matches[0][1] == "ok"
                  and matches[0][0] in ("ab" if expected == "v1" else "c"), "wrong generation")
        else:
            check(not matches and audit["model_version"] == "unassigned"
                  and audit["outcome"] == expected, "unsafe refusal")
        requests.append(dict(side=side, event=event, http=status, result=expected))

    def decide(name, observed, expected=False):
        check(bool(observed) == expected, "unexpected decision: " + name)
        decisions[name] = bool(observed)

    try:
        pool.start(old, new)
        leader = pool.wait_control("east", "elect", 10)
        first = pool.control("east", "publish", leader, 0, "-", old["manifest"])
        check(first > leader, "bootstrap failed")
        decide("contender", pool.control("west", "elect", 4))
        start = time.monotonic_ns()
        east = pool.ids["control-east"]
        capture("docker", "stop", "-t", "2", east)
        record("west", "leader_down", "v1")
        successor = pool.wait_control("west", "elect", 150)
        times["takeover"] = elapsed(start)
        capture("docker", "start", east)
        check(pool.wait_control("east", "current") == first, "restart mismatch")
        record("east", "rejoin", "v1")
        promote = (first, new["base"], new["manifest"])
        decide("expired", pool.control("east", "publish", leader, *promote))
        decide("wrong_owner", pool.control("east", "publish", successor, *promote))
        decide("stale_base", pool.control("west", "publish", successor, first,
                                          "0" * 64, new["manifest"]))
        a, b = secrets.token_hex(32), secrets.token_hex(32)
        decide("a", pool.ticket("east", "claim", first, "a", a), True)
        decide("b", pool.ticket("west", "claim", first, "b", b), True)
        decide("conflict", pool.ticket("west", "claim", first, "a", b))
        decide("foreign_delete", pool.ticket("west", "release", first, "a", a))
        decide("wrong_nonce", pool.ticket("east", "release", first, "a", b))
        pool.probe("c", "verify", new)
        start = time.monotonic_ns()
        second = pool.control("west", "publish", successor, *promote)
        times["promotion"] = elapsed(start)
        check(first < successor < second, "promotion failed")
        decide("stale_claim", pool.ticket("east", "claim", first, "c", a))
        barrier = ("drain", successor, second, first)
        start = time.monotonic_ns()
        decide("two_held", pool.control("west", *barrier))
        decide("release_a", pool.ticket("east", "release", first, "a", a), True)
        decide("one_held", pool.control("west", *barrier))
        decide("release_b", pool.ticket("west", "release", first, "b", b), True)
        for slot in ("a", "b"):
            pool.probe(slot, "idle")
        drained = pool.control("west", *barrier)
        check(drained > second, "global drain missing")
        times["drain"] = elapsed(start)
        decide("replayed_drain", pool.control("west", *barrier))
        with ThreadPoolExecutor(max_workers=1) as executor:
            ongoing = executor.submit(pool.request, "east", 128)
            pool.probe("c", "busy")
            response = pool.request("west")
            record("east", "exclusive", "v2", ongoing.result(timeout=25))
            record("west", "contended", "model_busy", response)
        capture("docker", "network", "disconnect", pool.quorum, east)
        try:
            record("east", "partition", "runtime_untrusted")
            record("west", "partition", "v2")
        finally:
            capture("docker", "network", "connect", pool.quorum, east)
        check(pool.wait_control("east", "current") == second, "partition recovery")
        record("east", "reconnected", "v2")
        paused = []
        try:
            for member in ("kv1", "kv2"):
                paused.append(capture("docker", "pause", pool.ids[member]))
                if member == "kv1":
                    check(pool.wait_control("east", "current") == second, "majority unavailable")
                    record("east", "one_down", "v2")
            start = time.monotonic_ns()
            for side in GATES:
                record(side, "no_majority", "runtime_untrusted")
            times["deny_both"] = elapsed(start)
        finally:
            start = time.monotonic_ns()
            for cid in reversed(paused):
                capture("docker", "unpause", cid)
        reunited = pool.membership()
        check(pool.members == reunited, "cluster replaced")
        restored = {side: pool.wait_control(side, "current") for side in GATES}
        check(set(restored.values()) == {second}, "quorum recovery mismatch")
        for side in GATES:
            record(side, "restored", "v2")
        times["restore_both"] = elapsed(start)
        paired = [pool.paired_admission("east")]
        rotation = identity.rotate(pool, second, record)
        channel = dataplane.exercise(pool, second, new)
        renewal = runtime_policy.workload(workload.exercise(pool, second, record), second)
        paired.append(pool.paired_admission("west"))
        recovery = failover.exercise(pool, second, record)
        return dict(schema=6, admission=dict(image=runtime_policy.REDIS, probes=paired), failover=recovery, workload=renewal, data_plane=channel, identity=rotation, etcd=ETCD, before=pool.members, after=reunited,
                    initial=old["manifest"], promoted=new["manifest"],
                    revisions=[leader, first, successor, second, drained], restored=restored,
                    decisions=decisions, requests=requests, timings_ms=times)
    finally:
        if pool.layout.exists():
            pool.compose("down", "--timeout", "45")
