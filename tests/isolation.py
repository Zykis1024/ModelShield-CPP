"""Mutation controls for runtime and signed evidence, no container privileges required."""
import copy
import json
from pathlib import Path
from statistics import median
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from guard_contract import Failure, ROOT, load
import runtime_policy as policy
from release import digest


def container():
    mounts = [dict(Destination=d, Type="bind", RW=False)
              for d in ("/model", "/keys/data.key", "/trust/publisher.pub.pem")]
    host = dict(ReadonlyRootfs=True, Privileged=False, PortBindings={}, CapAdd=None, CapDrop=["ALL"],
                PidMode="", IpcMode="private", Devices=[], SecurityOpt=["no-new-privileges:true"],
                Memory=2 << 30, MemorySwap=2 << 30, PidsLimit=128, NanoCpus=2_000_000_000,
                Tmpfs={"/scratch": "rw,noexec,nosuid,nodev"},
                Ulimits=[dict(Name="nofile", Soft=256, Hard=256), dict(Name="core", Soft=0, Hard=0)])
    return dict(Config=dict(User="10001:10001"), HostConfig=host, Mounts=mounts)


class Runtime(unittest.TestCase):
    def setUp(self):
        self.events = load(policy.POLICY)[0]["events"]
        self.report = dict(revision="f"*40, architecture="arm64", config_digest="sha256:"+"1"*64,
                           cases={k: dict(isolation=copy.deepcopy(self.events))
                                  for k in ("valid", "bad_signature", "wrong_pin", "key_permissions")},
                           refusals=dict(cpus="cpu.max", pids_limit="pids.max", ulimits="rlimit",
                                         memlock="key_memory_failed"))

    def test_privileges_and_namespaces(self):
        info = container()
        policy.inspect_container(info)
        for key, value in dict(Privileged=True, CapAdd=["ANY"], CapDrop=[], SecurityOpt=[],
                               PidMode="host", IpcMode="host", Devices=["extra"], DeviceRequests=[{}],
                               ReadonlyRootfs=False, PortBindings={"8080/tcp": []}).items():
            with self.subTest(key=key), self.assertRaises(Failure):
                policy.inspect_container(info | {"HostConfig": info["HostConfig"] | {key: value}})
        for user in ("0:1", "1:0", "root", "1"):
            with self.assertRaises(Failure):
                policy.inspect_container(info | {"Config": {"User": user}})

    def test_resources(self):
        info = container()
        for key in ("Memory", "MemorySwap", "PidsLimit", "NanoCpus", "Ulimits"):
            with self.subTest(key=key), self.assertRaises(Failure):
                value = [] if key == "Ulimits" else 0
                policy.inspect_container(info | {"HostConfig": info["HostConfig"] | {key: value}})

    def test_filesystem(self):
        for i in range(3):
            info = container()
            info["Mounts"][i]["RW"] = True
            with self.assertRaises(Failure):
                policy.inspect_container(info)
        for flag in ("nodev", "nosuid", "noexec"):
            info = container()
            fs = info["HostConfig"]["Tmpfs"]
            fs["/scratch"] = fs["/scratch"].replace(flag, "")
            with self.assertRaises(Failure):
                policy.inspect_container(info)

    def test_order(self):
        first, last = self.events
        log = [first, dict(event="listening"), last, dict(event="state")]
        self.assertEqual(policy.checkpoints(log), self.events)
        for changed in (log[1:], log[::-1], log + [last], self.events, log[:2] + log[:1] + log[2:]):
            with self.assertRaises(Failure):
                policy.checkpoints(changed)

    def test_event_identity(self):
        for i, row in enumerate(self.events):
            for key in row:
                bad = copy.deepcopy(self.events)
                bad[i].pop(key)
                with self.assertRaises(Failure):
                    policy.validate(bad)
        with self.assertRaises(Failure):
            policy.validate([self.events[0] | {"dumpable": 0}, self.events[1]])

    def test_recipe_and_refusals(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            recipe = dest / "compose.yaml"
            recipe.write_bytes(policy.RECIPE.read_bytes())
            policy.candidate(dest, self.report)
            for name in self.report["refusals"]:
                bad = copy.deepcopy(self.report)
                bad["refusals"].pop(name)
                with self.assertRaisesRegex(Failure, "isolation_refusals"):
                    policy.candidate(dest, bad)
            recipe.write_text(recipe.read_text().replace("cpus: 2.0", "cpus: 1.0"))
            with self.assertRaisesRegex(Failure, "isolation_recipe"):
                policy.candidate(dest, self.report)

    def test_gateway_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path / "compose.yaml").write_bytes(policy.RECIPE.read_bytes())
            (path / "acceptance.json").write_text(json.dumps(self.report))
            joint = self.joint()
            self.assertEqual(policy.report(path, joint)["architecture"], "arm64")
            for key in ("valid", "invalid"):
                with self.assertRaisesRegex(Failure, "isolation_mismatch"):
                    policy.report(path, joint | {key: {}})

    def joint(self):
        initial = dict(event="runtime_watch", status="verified", reason="none", checks=1)
        blocked = dict(status="quarantined", reason="cpu", checks=50)
        closed = dict(metric="cpu", state=blocked, live=200, ready=503,
                      attempts=69, direct=503, gateway=503)
        watch = dict(before=dict(metric="verified", live=200, ready=200, attempts=69,
                                 state=dict(status="verified", reason="none", checks=42)),
                     drift=closed, restored=copy.deepcopy(closed),
                     offline=dict(metric="unreachable"), audited=2, mock=200)
        rows = [dict(event=name, slot=slot, version=version, http=200 if slot else 503)
                for name, slot, version in policy.ROUTES]
        drill = dict(schema=1, initial="1"*64, promoted="2"*64, highest=2,
                     rollback="rollback_denied", requests=rows,
                     timings_ms=dict(failover=10, recovery=90, promotion=40, drain=2, replacement=60))
        cluster = dict(cluster="100", members=["123", "124", "125"])
        credentials = dict(schema=1, protocol="TLSv1.3", revision=12, denials=2,
                           rbac=dict.fromkeys(policy.PERMISSIONS, "denied"),
                           checks=dict(policy.TLS_RESULTS, original_server="a"*64, new_server="b"*64),
                           previous="c"*64, active="d"*64, switch_ms=250, revoke_ms=25, server_ms=80)
        channel = dict(schema=1, revision=12, manifest="2"*64, protocol="TLSv1.3",
                       transport_negatives=dict(policy.CHANNEL_TESTS), checks=dict(policy.GRANT_REFUSALS),
                       race=[200, 403], attempts=1,
                       ready_us={k: list(range(1,21)) for k in ("fresh","reused")},
                       p95_us=dict(fresh=19, reused=19))
        def pins(labels, start):
            return {k:f"{i:064x}" for i,k in enumerate(labels,start)}
        renewal = dict(schema=1, epoch=12, previous=pins(["east","west","a","b","c"],1),
                       active=pins(["east","west","a","b","c"],6), checks=copy.deepcopy(policy.RENEWAL_CHECKS),
                       failures=2, switch_ms=100, retired_ms=12500, ttl=900, grace=12,
                       revisions=[3]*3, boot=pins("abc",11), after=pins("abc",11))
        history = [[f"{n:064x}",n] for n in (20,22,26,27,28)]
        active = pins(renewal["active"],14)
        recovery = dict(schema=1, epoch=12, cluster="100", ttl=8, terms=[21,23,25],
                        history=history, takeover_ms=[8000,8010], checks=dict(policy.ISSUER_CHECKS),
                        repair=history[1][0], replay=active["east"], previous=renewal["active"].copy(),
                        active=active, revisions=[5]*3, after=renewal["after"].copy())
        control = dict(schema=6, admission=dict(image=policy.REDIS,
                       probes=[["east", 200, "west", 409, 1], ["west", 200, "east", 409, 1]]),
                       failover=recovery, workload=renewal, data_plane=channel, identity=credentials, etcd=policy.ETCD, initial="1"*64, promoted="2"*64,
                       before=cluster, after=copy.deepcopy(cluster), revisions=[2, 3, 7, 12, 15],
                       restored=dict(east=12, west=12), decisions=policy.DECISIONS.copy(),
                       timings_ms=dict(takeover=5000, promotion=400, drain=200,
                                       deny_both=3500, restore_both=1000),
                       requests=[dict(event=e, side=s, result=r,
                                      http=200 if r in ("v1", "v2") else 503)
                                 for s, e, r in policy.ADMISSIONS])
        return dict(pairs=30, rollout=drill, consensus=control,
                    valid=dict(isolation=self.events, watch=watch, final=dict(attempts=69),
                                         transitions=[initial, dict(blocked, event="runtime_watch")]),
                    invalid=dict(isolation=self.events, transitions=[initial]))

    def test_identity_replay(self):
        valid = self.joint()["consensus"]["identity"]
        policy.identity(valid, 12)
        for field in valid:
            bad = valid.copy()
            del bad[field]
            with self.assertRaisesRegex(Failure, "identity_shape"):
                policy.identity(bad, 12)
        for field, value in (("schema", True), ("protocol", "TLSv1.2"), ("revision", 15),
                             ("revision", 12.0), ("denials", 1), ("active", valid["previous"]),
                             ("previous", "x"*64), ("switch_ms", 0), ("revoke_ms", True),
                             ("server_ms", -1), ("checks", None)):
            with self.assertRaises(Failure):
                policy.identity(valid | {field: value}, 12)
        for field in ("rbac", "checks"):
            for name in valid[field]:
                for value in ("allowed", "200" if valid[field][name] != "200" else "403"):
                    bad = copy.deepcopy(valid)
                    bad[field][name] = value
                    with self.assertRaises(Failure):
                        policy.identity(bad, 12)
        for name in ("new_server", "original_server"):
            bad = copy.deepcopy(valid)
            bad["checks"][name] = valid["active"]
            with self.assertRaisesRegex(Failure, "identity_rotation"):
                policy.identity(bad, 12)

    def test_issuer_failover(self):
        data = self.joint()["consensus"]
        proof = data["failover"]
        def replay(row):
            policy.failover(row, data["workload"], data["before"]["cluster"], 15)
        replay(proof)
        for key in proof:
            with self.assertRaisesRegex(Failure, "issuer_shape"):
                replay({k:v for k,v in proof.items() if k != key})
        for key in policy.ISSUER_CHECKS:
            with self.assertRaisesRegex(Failure, "issuer_refusals"):
                replay(proof | {"checks":proof["checks"] | {key:"allowed"}})
        for key, val in (("epoch",13), ("cluster","1"), ("terms",[21,25,23]),
                         ("repair","f"*64), ("history",proof["history"][::-1]),
                         ("takeover_ms",[True,10]), ("after",{}), ("revisions",[5,4,5]),
                         ("previous",{}), ("active",proof["previous"]), ("ttl",8.0)):
            with self.assertRaises(Failure):
                replay(proof | {key:val})

    def test_workload(self):
        proof = self.joint()["consensus"]["workload"]
        policy.workload(proof,12)
        for name in proof:
            with self.assertRaisesRegex(Failure,"workload_shape"):
                policy.workload({k:v for k,v in proof.items() if k != name},12)
        for name in proof["checks"]:
            with self.assertRaisesRegex(Failure,"workload_refusals"):
                policy.workload(proof | {"checks":proof["checks"] | {name:True}},12)
        for k,v in (("epoch",11),("revisions",[3,3,2]),("failures",False),("schema",True),
                    ("previous",proof["active"]),("ttl",0),("retired_ms",101),
                    ("switch_ms",0),("grace",0),("boot",{}),("active",None),
                    ("after",proof["boot"] | {"c":"0"*64})):
            with self.assertRaises(Failure):
                policy.workload(proof | {k:v},12)

    def test_channel(self):
        valid = self.joint()["consensus"]["data_plane"]
        def reject(row):
            with self.assertRaises(Failure):
                policy.data_plane(row, 12, "2"*64)
        for k in valid:
            reject({f:v for f,v in valid.items() if f != k})
        for key in valid["checks"]:
            reject(valid | {"checks":valid["checks"] | {key:200}})
        for name, value in (("attempts",True),("revision",11),("race",[200,200]),
                            ("manifest","1"*64),("protocol","TLSv1.2"),("schema",True),
                            ("transport_negatives","allowed"),("unexpected","secret")):
            reject(valid | {name:value})
        for label in ("fresh", "reused"):
            for samples in ([1]*19, [True]*20, [5]*20):
                reject(valid | {"ready_us":valid["ready_us"] | {label:samples}})
            reject(valid | {"p95_us":valid["p95_us"] | {label:19.0}})

    def test_consensus(self):
        joint = self.joint()
        policy.consensus(joint)
        original = joint["consensus"]
        for value in (True, 1.0, 0, 2):
            bad = copy.deepcopy(original)
            bad["admission"]["probes"][0][-1] = value
            with self.assertRaisesRegex(Failure, "consensus_admission"):
                policy.consensus({"consensus": bad})
        for field in original:
            bad = original.copy()
            del bad[field]
            with self.assertRaisesRegex(Failure, "consensus_shape"):
                policy.consensus({"consensus": bad})
        for field, value in (("schema", True), ("etcd", "latest"), ("promoted", "1"*64),
                             ("before", dict(cluster="100", members=["11"]*3)),
                             ("after", original["after"] | {"cluster": "101"}),
                             ("revisions", [True, 3, 7, 12, 15]), ("revisions", [2, 3, 3, 12, 15]),
                             ("restored", dict(east=3, west=12)), ("restored", dict(east=12.0, west=12)),
                             ("requests", original["requests"][::-1])):
            with self.assertRaises(Failure):
                policy.consensus({"consensus": original | {field: value}})
        for key, value in policy.DECISIONS.items():
            for forged in (not value, int(value)):
                bad = copy.deepcopy(joint)
                bad["consensus"]["decisions"][key] = forged
                with self.assertRaisesRegex(Failure, "consensus_fence"):
                    policy.consensus(bad)
        for key in original["timings_ms"]:
            bad = copy.deepcopy(joint)
            bad["consensus"]["timings_ms"][key] = False
            with self.assertRaisesRegex(Failure, "consensus_measurements"):
                policy.consensus(bad)
        for index in range(len(policy.ADMISSIONS)):
            bad = copy.deepcopy(joint)
            bad["consensus"]["requests"].pop(index)
            with self.assertRaisesRegex(Failure, "consensus_routes"):
                policy.consensus(bad)

    def test_watch(self):
        for field, value in (("checks", 42), ("checks", True), ("checks", 51), ("reason", "none")):
            joint = self.joint()
            joint["valid"]["watch"]["drift"]["state"][field] = value
            with self.assertRaises(Failure):
                policy.continuous(joint)
        for phase in ("before", "drift", "restored", "offline", "audited", "mock"):
            joint = self.joint()
            joint["valid"]["watch"].pop(phase)
            with self.assertRaises(Failure):
                policy.continuous(joint)
        for case in ("valid", "invalid"):
            joint = self.joint()
            joint[case]["transitions"].pop()
            with self.assertRaises(Failure):
                policy.continuous(joint)

    def test_rollout_replay(self):
        joint = self.joint()
        policy.rollout(joint)
        for index in range(13):
            bad = copy.deepcopy(joint)
            bad["rollout"]["requests"].pop(index)
            with self.assertRaisesRegex(Failure, "rollout_routes"):
                policy.rollout(bad)
        for key, value in (("highest", 1), ("rollback", "allowed"), ("promoted", "1"*64),
                           ("schema", True), ("requests", joint["rollout"]["requests"][::-1])):
            with self.assertRaises(Failure):
                policy.rollout({"rollout": joint["rollout"] | {key: value}})
        for key, value in (("recovery", 2), ("drain", True), ("promotion", -1)):
            bad = copy.deepcopy(joint)
            bad["rollout"]["timings_ms"][key] = value
            with self.assertRaisesRegex(Failure, "rollout_measurements"):
                policy.rollout(bad)
        for index in (7, 8):
            bad = copy.deepcopy(joint)
            bad["rollout"]["requests"][index].update(http=200, slot="a", version="v1")
            with self.assertRaisesRegex(Failure, "rollout_routes"):
                policy.rollout(bad)

    def test_frozen_snapshot_mount(self):
        data = container()
        extra = dict(Destination="/snapshot", Type="bind", RW=False)
        data["Mounts"].append(extra)
        policy.inspect_container(data, frozen=True)
        with self.assertRaises(Failure):
            policy.inspect_container(data)
        extra["RW"] = True
        with self.assertRaises(Failure):
            policy.inspect_container(data, frozen=True)

    def test_timings(self):
        data = load(ROOT / "experiments/isolation/arm64.json")[0]
        self.assertEqual(data["compose_sha256"], digest(policy.RECIPE))
        rows = data["trials"]
        self.assertEqual("".join(r["side"] for r in rows), "ABBABAAB")
        self.assertEqual(len({r["response"] for r in rows}), 1)
        for side in "AB":
            chosen = [r for r in rows if r["side"] == side]
            samples = sorted(v for r in chosen for v in r["request_ns"])
            self.assertEqual(len(samples), 40)
            self.assertGreater(min(samples), 0)
            summary = data["summary"][side]
            self.assertEqual(summary["ready_ms"], median(r["ready_ms"] for r in chosen))
            self.assertEqual(summary["p50_ms"], median(samples)/1e6)
            self.assertEqual(summary["p95_ms"], samples[37]/1e6)
            self.assertEqual(summary["serial_rps"], round(40e9/sum(samples), 4))


if __name__ == "__main__":
    unittest.main()
