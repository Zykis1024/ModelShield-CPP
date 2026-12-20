"""Two private admission paths backed by three real etcd members."""

import http.client
import json
import secrets
import shutil
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor

from rollout import CHAT, Fleet, SLOTS, elapsed, provision
from run import capture, check, inspect, logs

ETCD = "gcr.io/etcd-development/etcd@sha256:397189418d1a00e500c0605ad18d1baf3b541a1004d768448c367e48071622e5"
GATES = {"east": "gateway", "west": "gateway-west"}
MEMBERS = """
import http.client,json,time
end = time.monotonic()+40
while time.monotonic()<end:
    try:
        rows = []
        for host in ("kv1","kv2","kv3"):
            c = http.client.HTTPConnection(host,2379,timeout=2)
            c.request("POST","/v3/maintenance/status","{}",{"Content-Type":"application/json"})
            row = json.load(c.getresponse())
            c.close()
            h = row["header"]
            rows.append([h["cluster_id"], h["member_id"], row["leader"], row["version"]])
        if len({r[2] for r in rows}) == 1 and rows[0][2] in {r[1] for r in rows}:
            print(json.dumps(rows))
            break
    except (OSError,KeyError,ValueError,http.client.HTTPException):
        pass
    time.sleep(.25)
else:
    raise TimeoutError("members not ready")
"""
RESERVE = """
import http.client, json, sys
action, epoch, slot, nonce = sys.argv[1:]
conn = http.client.HTTPConnection("admission",8090,timeout=5)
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
             "-f", self.gateway / "consensus.yaml", *args],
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
        self.configure(dict(a=old, b=old, c=new))
        self.compose("up", "-d", "--no-build")
        self.ids, self.ports = {}, {}
        self.quorum = self.project + "_quorum"
        for name in (*GATES.values(), "control-east", "control-west", "kv1", "kv2", "kv3"):
            cid = self.compose("ps", "-aq", name)
            info = inspect(cid)
            labels = info["Config"]["Labels"]
            member = name.startswith("kv")
            edge = name in GATES.values()
            networks = set(info["NetworkSettings"]["Networks"])
            check(labels["com.docker.compose.project"] == self.project
                  and labels["com.docker.compose.service"] == name
                  and info["Image"] == (inspect(ETCD)["Id"] if member else self.tag)
                  and info["HostConfig"]["ReadonlyRootfs"]
                  and (self.quorum in networks) == (not edge), "control identity or isolation")
            if edge:
                address = self.compose("port", name, "8000")
                check(address.startswith("127.0.0.1:") and
                      not any(m["Type"] == "bind" for m in info["Mounts"]), "exposed gateway")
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

    def membership(self):
        rows = json.loads(capture("docker", "exec", self.ids["control-west"],
                                  "python", "-I", "-c", MEMBERS))
        members = [row[1] for row in rows]
        check(len(set(members)) == 3 and len({row[0] for row in rows}) == 1 and
              all(row[3] == "3.6.8" for row in rows), "wrong cluster")
        return dict(cluster=rows[0][0], members=members)

    def control(self, side, *args):
        return int(capture("docker", "exec", self.ids["control-" + side], "python", "-m",
                           "app.coordination", *map(str, args)))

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
        result = capture("docker", "exec", self.ids[GATES[side]], "python", "-I", "-c",
                         RESERVE, action, str(epoch), slot, nonce)
        check(result in ("True", "False"), "invalid admission")
        return result == "True"

    def request(self, side, tokens=4):
        conn = http.client.HTTPConnection("127.0.0.1", self.ports[GATES[side]], timeout=25)
        try:
            body = dict(model="modelshield-local", max_tokens=tokens,
                        messages=[dict(role="user", content="Write a long story about rain.")])
            conn.request("POST", CHAT, json.dumps(body), {"Content-Type": "application/json",
                         "Authorization": "Bearer " + self.token})
            response = conn.getresponse()
            data = json.loads(response.read())
            check((response.status == 200 and data["choices"][0]["message"]["content"])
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
        leader = pool.wait_control("east", "elect", 6)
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
        return dict(schema=1, etcd=ETCD, before=pool.members, after=reunited,
                    initial=old["manifest"], promoted=new["manifest"],
                    revisions=[leader, first, successor, second, drained], restored=restored,
                    decisions=decisions, requests=requests, timings_ms=times)
    finally:
        if pool.layout.exists():
            pool.compose("down", "--timeout", "45")
