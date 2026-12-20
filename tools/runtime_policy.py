"""Verify the container boundary and replay the service's two kernel checkpoints."""
import hashlib
import json

from guard_contract import ROOT, load, require

POLICY = ROOT / "contracts/isolation.json"
RECIPE = ROOT / "deploy/compose.yaml"
NEGATIVE = {"cpus": ("1.0", "cpu.max"), "pids_limit": ("96", "pids.max"),
            "ulimits": ("{nofile: 128}", "rlimit")}


def validate(events):
    # JSON distinguishes false from 0 and true from 1. Require the entire ordered record.
    expected = load(POLICY)[0]["events"]
    require(json.dumps(events, sort_keys=True) == json.dumps(expected, sort_keys=True),
            "isolation_mismatch")


def checkpoints(log):
    events = [e for e in log if e.get("event") == "isolation"]
    validate(events)
    order = [e["event"] for e in log if e.get("event") in ("isolation", "listening", "state")]
    require(order == ["isolation", "listening", "isolation", "state"], "isolation_order")
    return events


def inspect_container(info):
    host = info["HostConfig"]
    user = info["Config"]["User"].split(":")
    require(len(user) == 2 and all(v.isdecimal() and int(v) > 0 for v in user), "runtime_user")
    require(host["ReadonlyRootfs"] and not host["Privileged"] and not host["PortBindings"]
            and not host["CapAdd"] and set(host["CapDrop"]) == {"ALL"}
            and host["PidMode"] in ("", "private") and host["IpcMode"] in ("private", "none")
            and not host["Devices"] and not host.get("DeviceRequests")
            and host["SecurityOpt"] in (["no-new-privileges:true"], ["no-new-privileges=true"],
                                        ["no-new-privileges"]), "runtime_privilege")
    require(host["Memory"] == host["MemorySwap"] == 2 << 30 and host["PidsLimit"] == 128
            and host["NanoCpus"] == 2_000_000_000, "runtime_budget")
    limits = {v["Name"]: (v["Soft"], v["Hard"]) for v in host["Ulimits"]}
    require(limits.get("core") == (0, 0) and limits.get("nofile") == (256, 256), "runtime_limits")
    binds = [m for m in info["Mounts"] if m["Type"] == "bind"]
    require(len(binds) == 3 and all(not m["RW"] for m in binds)
            and {m["Destination"] for m in binds} == {"/model", "/trust/publisher.pub.pem", "/keys/data.key"}
            and all(m["Type"] == "bind" or (m["Type"] == "tmpfs" and m["Destination"] == "/scratch")
                    for m in info["Mounts"]), "runtime_binds")
    require(set(host["Tmpfs"]) == {"/scratch"} and
            {"rw", "noexec", "nosuid", "nodev"} <= set(host["Tmpfs"]["/scratch"].split(",")),
            "runtime_scratch")


def candidate(dist, acceptance):
    require((dist / "compose.yaml").read_bytes() == RECIPE.read_bytes(), "isolation_recipe")
    expected = {k: reason for k, (_, reason) in NEGATIVE.items()}
    expected["memlock"] = "key_memory_failed"
    require(acceptance.get("refusals") == expected, "isolation_refusals")
    require(set(acceptance["cases"]) == {"valid", "wrong_pin", "key_permissions", "bad_signature"},
            "isolation_scenarios")
    for row in acceptance["cases"].values():
        validate(row.get("isolation"))


def report(dist, joint):
    acceptance, acceptance_sha = load(dist / "acceptance.json")
    candidate(dist, acceptance)
    for name in ("valid", "invalid"):
        validate(joint[name].get("isolation"))
    return {"schema": 2, "watch": continuous(joint), "revision": acceptance["revision"], "architecture": acceptance["architecture"],
            "policy_sha256": load(POLICY)[1], "compose_sha256": hashlib.sha256(RECIPE.read_bytes()).hexdigest(),
            "acceptance_sha256": acceptance_sha, "config_digest": acceptance["config_digest"],
            "refusals": acceptance["refusals"], "events": acceptance["cases"]["valid"]["isolation"],
            "scenarios": sorted(acceptance["cases"]), "gateway_scenarios": ["valid", "invalid"]}


def continuous(joint):
    """Reconstruct the drill from live counters and a closed transition contract."""
    valid, invalid = joint["valid"], joint["invalid"]
    watch = valid.get("watch")
    require(isinstance(watch, dict), "watch_missing")
    def counter(phase):
        row = watch.get(phase)
        require(isinstance(row, dict) and isinstance(row.get("state"), dict), "watch_sample")
        return row["state"].get("checks")

    before, after = counter("before"), counter("drift")
    attempts = valid["final"]["attempts"]
    require(type(before) is int and type(after) is int and 1 < before < after < 2**53
            and type(attempts) is int and attempts == 9 + 2 * joint["pairs"], "watch_progress")
    initial = dict(event="runtime_watch", status="verified", reason="none", checks=1)
    denied = dict(status="quarantined", reason="cpu", checks=after)
    ready = dict(metric="verified", live=200, ready=200, attempts=attempts,
                 state=dict(status="verified", reason="none", checks=before))
    closed = dict(metric="cpu", live=200, ready=503, attempts=attempts,
                  state=denied, direct=503, gateway=503)
    expected = dict(before=ready, drift=closed, restored=closed,
                    offline=dict(metric="unreachable"), audited=2, mock=200)

    def eq(a, b):
        return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)

    require(eq(watch, expected) and eq(valid.get("transitions"), [initial, dict(denied, event="runtime_watch")])
            and eq(invalid.get("transitions"), [initial]) and "watch" not in invalid, "watch_mismatch")
    return watch
