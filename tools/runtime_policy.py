"""Verify the container boundary and replay the service's two kernel checkpoints."""
import hashlib
import json

from guard_contract import ROOT, hex_id, load, require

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


def inspect_container(info, *, frozen=False, secure=False):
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
    expected = {"/model", "/trust/publisher.pub.pem", "/keys/data.key"}
    if frozen:
        expected.add("/snapshot")
    if secure:
        expected.add("/channel")
        require(frozen and info["Config"]["Healthcheck"]["Test"] ==
                ["CMD", "/bin/modelshield-server", "--probe-tls", "ready", "8080"], "runtime_probe")
    require(len(binds) == len(expected) and all(not m["RW"] for m in binds)
            and {m["Destination"] for m in binds} == expected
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
    return {"schema": 8, "consensus": consensus(joint), "watch": continuous(joint), "rollout": rollout(joint),
            "revision": acceptance["revision"], "architecture": acceptance["architecture"],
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


ROUTES = (
    ("bad_signature", "a", "v1"), ("balance", "b", "v1"), ("crash", "b", "v1"),
    ("quarantine", "a", "v1"), ("staged", "a", "v1"), ("promoted", "c", "v2"),
    ("drained", "a", "v1"), ("no_downgrade", "", "unassigned"),
    ("restart", "", "unassigned"), ("recovered", "c", "v2"),
    ("rolled_a", "a", "v2"), ("rolled_b", "b", "v2"), ("balanced", "c", "v2"),
)


def rollout(joint):
    """Verify ordered routing observations. The two unavailable calls must fail closed."""
    data = joint.get("rollout")
    require(isinstance(data, dict) and set(data) == {
        "schema", "initial", "promoted", "highest", "rollback", "timings_ms", "requests",
    }, "rollout_shape")
    require(type(data["schema"]) is int and data["schema"] == 1
            and hex_id(data["initial"]) and hex_id(data["promoted"])
            and data["initial"] != data["promoted"] and type(data["highest"]) is int
            and data["highest"] == 2 and data["rollback"] == "rollback_denied", "rollout_floor")
    times = data["timings_ms"]
    require(isinstance(times, dict)
            and set(times) == {"failover", "recovery", "drain", "promotion", "replacement"}
            and all(type(n) is int and 0 < n <= 1500000 for n in times.values())
            and times["recovery"] >= times["failover"], "rollout_measurements")
    expected = [dict(event=name, slot=slot, version=version, http=200 if slot else 503)
                for name, slot, version in ROUTES]
    require(json.dumps(data["requests"], sort_keys=True) == json.dumps(expected, sort_keys=True),
            "rollout_routes")
    return data


ETCD = "gcr.io/etcd-development/etcd@sha256:397189418d1a00e500c0605ad18d1baf3b541a1004d768448c367e48071622e5"
ADMISSIONS = (
    ("west", "leader_down", "v1"), ("east", "rejoin", "v1"),
    ("east", "exclusive", "v2"), ("west", "contended", "model_busy"),
    ("east", "partition", "runtime_untrusted"), ("west", "partition", "v2"),
    ("east", "reconnected", "v2"), ("east", "one_down", "v2"),
    ("east", "no_majority", "runtime_untrusted"), ("west", "no_majority", "runtime_untrusted"),
    ("east", "restored", "v2"), ("west", "restored", "v2"),
    ("east", "incomplete", "runtime_untrusted"), ("west", "unaffected", "v2"),
    ("east", "repaired", "v2"), ("east", "rotated", "v2"),
    ("east", "stale_client", "runtime_untrusted"), ("east", "retired", "v2"),
    ("east", "new_anchor", "v2"),
    ("east", "issuer_down", "v2"), ("west", "partial_update", "v2"),
    ("east", "inflight_rotation", "v2"), ("east", "new_gateway", "v2"),
    ("west", "peer_gateway", "v2"), ("east", "retirement", "v2"),
    ("east", "vault_offline", "runtime_untrusted"), ("west", "vault_isolation", "v2"),
    ("east", "vault_restored", "v2"),
    ("east", "issuer_partition", "v2"), ("west", "issuer_crash", "v2"),
    ("east", "issuer_split", "v2"), ("west", "issuer_split", "v2"),
    ("east", "issuer_recovered", "v2"), ("west", "issuer_recovered", "v2"),
)
DECISIONS = dict(contender=False, expired=False, wrong_owner=False, stale_base=False,
                 a=True, b=True, conflict=False, foreign_delete=False, wrong_nonce=False,
                 stale_claim=False, two_held=False, release_a=True, one_held=False,
                 release_b=True, replayed_drain=False)


REDIS = "redis@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe"


def consensus(joint):
    """Replay the release and admission contract independently of the live driver."""
    data = joint.get("consensus")
    require(isinstance(data, dict) and set(data) == {
        "schema", "etcd", "before", "after", "initial", "promoted", "revisions", "restored",
        "admission", "requests", "decisions", "timings_ms", "identity", "data_plane", "workload", "failover",
    }, "consensus_shape")
    require(type(data["schema"]) is int and data["schema"] == 6 and data["etcd"] == ETCD
            and hex_id(data["initial"]) and hex_id(data["promoted"])
            and data["initial"] != data["promoted"], "consensus_identity")
    expected = dict(image=REDIS, probes=[["east", 200, "west", 409, 1], ["west", 200, "east", 409, 1]])
    require(json.dumps(data["admission"], sort_keys=True) == json.dumps(expected, sort_keys=True),
            "consensus_admission")
    cluster = data["before"]
    require(isinstance(cluster, dict) and set(cluster) == {"cluster", "members"}
            and isinstance(cluster["members"], list) and len(cluster["members"]) == 3
            and all(isinstance(n, str) and n.isascii() and n.isdecimal() and len(n) <= 20
                    and not n.startswith("0") and int(n) < 2**64
                    for n in [cluster["cluster"], *cluster["members"]])
            and len(set(cluster["members"])) == 3 and cluster == data["after"], "consensus_cluster")
    revs = data["revisions"]
    require(isinstance(revs, list) and len(revs) == 5
            and all(type(n) is int and 0 < n < 2**63 for n in revs)
            and all(a < b for a, b in zip(revs, revs[1:]))
            and isinstance(data["restored"], dict) and set(data["restored"]) == {"east", "west"}
            and all(type(n) is int and n == revs[3] for n in data["restored"].values()),
            "consensus_revision")
    identity(data["identity"], revs[3])
    data_plane(data["data_plane"], revs[3], data["promoted"])
    workload(data["workload"], revs[3])
    failover(data["failover"], data["workload"], cluster["cluster"], revs[-1])
    require(isinstance(data["decisions"], dict) and data["decisions"] == DECISIONS
            and all(type(v) is bool for v in data["decisions"].values()), "consensus_fence")
    expected = [dict(side=side, event=event, result=result,
                     http=200 if result in ("v1", "v2") else 503)
                for side, event, result in ADMISSIONS]
    require(json.dumps(data["requests"], sort_keys=True) == json.dumps(expected, sort_keys=True),
            "consensus_routes")
    times = data["timings_ms"]
    require(isinstance(times, dict)
            and set(times) == {"takeover", "promotion", "drain", "deny_both", "restore_both"}
            and all(type(n) is int and 0 < n <= 1500000 for n in times.values()),
            "consensus_measurements")
    return data


PERMISSIONS = ("broker_publish", "cross_slot", "cross_model", "operator_slot", "broker_admin")
TLS_RESULTS = dict(before="200", expired="tls_denied", foreign="tls_denied", missing="tls_denied",
                   wrong_side="403", wrong_server="hostname", not_active="403",
                   overlap_old="200", overlap_new="200", retired_session="403",
                   retired="403", active="200", old_anchor="unknown_issuer",
                   retired_server="unknown_issuer")


def identity(proof, epoch):
    """Require both live rotation directions and actual etcd authorization refusals."""
    require(isinstance(proof, dict) and set(proof) == {
        "schema", "protocol", "rbac", "checks", "previous", "active", "revision",
        "denials", "switch_ms", "revoke_ms", "server_ms",
    }, "identity_shape")
    require(type(proof["schema"]) is int and proof["schema"] == 1
            and proof["protocol"] == "TLSv1.3" and type(proof["revision"]) is int
            and proof["revision"] == epoch, "identity_binding")
    require(proof["rbac"] == dict.fromkeys(PERMISSIONS, "denied"), "identity_permissions")
    checks = proof["checks"]
    require(isinstance(checks, dict) and set(checks) == set(TLS_RESULTS) | {
        "original_server", "new_server"
    } and all(checks[k] == v for k, v in TLS_RESULTS.items()), "identity_checks")
    certs = (proof["previous"], proof["active"], checks["original_server"], checks["new_server"])
    require(all(hex_id(cert) for cert in certs) and len(set(certs)) == 4, "identity_rotation")
    require(type(proof["denials"]) is int and 2 <= proof["denials"] < 2**53
            and all(type(proof[k]) is int and 0 < proof[k] <= 1500000
                    for k in ("switch_ms", "revoke_ms", "server_ms")), "identity_measurements")
    return proof


CHANNEL_TESTS = dict(plaintext="refused", missing_cert="refused", tls12="refused",
                     wrong_name="mismatch", probe=["200", "403", "403"])
GRANT_REFUSALS = dict.fromkeys((
    "duplicate_permit", "missing", "altered_body", "altered_id", "altered_timeout",
    "altered_epoch", "duplicate_header", "expired", "wrong_boot", "replay",
    "other_gateway", "other_replica",
), 403) | {"wrong_manifest": 503}


def data_plane(proof, revision, manifest):
    require(isinstance(proof, dict) and set(proof) == {
        "schema", "revision", "manifest", "protocol", "transport_negatives",
        "checks", "race", "attempts", "ready_us", "p95_us",
    }, "channel_shape")
    require(type(proof["schema"]) is int and proof["schema"] == 1
            and type(proof["revision"]) is int and proof["revision"] == revision
            and proof["manifest"] == manifest and proof["protocol"] == "TLSv1.3"
            and proof["transport_negatives"] == CHANNEL_TESTS, "channel_binding")
    require(proof["checks"] == GRANT_REFUSALS and all(type(n) is int for n in proof["checks"].values())
            and proof["race"] == [200, 403] and all(type(n) is int for n in proof["race"])
            and type(proof["attempts"]) is int and proof["attempts"] == 1, "channel_grants")
    samples, p95 = proof["ready_us"], proof["p95_us"]
    require(isinstance(samples, dict) and isinstance(p95, dict)
            and set(samples) == set(p95) == {"fresh", "reused"}
            and all(isinstance(row, list) and len(row) == 20
                    and all(type(t) is int and 0 < t <= 18000000 for t in row)
                    and type(p95[k]) is int and sorted(row)[18] == p95[k]
                    for k, row in samples.items()), "channel_latency")
    return proof


RENEWAL_CHECKS = dict(partial=[2, 2, 1], mismatch=1, expired=1, rollback=3,
                      stale=["403", "403", "same_socket"], retired_signer="denied",
                      active_signer="active", stale_key=403)


def workload(proof, epoch):
    require(isinstance(proof, dict) and set(proof) == {
        "schema", "epoch", "previous", "active", "checks", "failures", "switch_ms",
        "retired_ms", "ttl", "grace", "revisions", "boot", "after",
    }, "workload_shape")
    require(all(type(proof[k]) is int and proof[k] == v for k,v in
                dict(schema=1, epoch=epoch, failures=2, ttl=900, grace=12).items())
            and proof["revisions"] == [3, 3, 3]
            and all(type(n) is int for n in proof["revisions"]), "workload_binding")
    require(json.dumps(proof["checks"], sort_keys=True) ==
            json.dumps(RENEWAL_CHECKS, sort_keys=True), "workload_refusals")
    pins = []
    for name in ("previous", "active", "boot", "after"):
        group = proof[name]
        slots = {"a", "b", "c"}
        if name in ("previous", "active"):
            slots.update(("east", "west"))
        require(isinstance(group, dict) and set(group) == slots and
                all(hex_id(pin) for pin in group.values()), "workload_identity")
        if name != "after":
            pins.extend(group.values())
    require(proof["boot"] == proof["after"] and len(set(pins)) == 13, "workload_continuity")
    switch, retired = proof["switch_ms"], proof["retired_ms"]
    require(type(switch) is int and type(retired) is int and 0 < switch < retired <= 120000
            and retired >= proof["grace"]*1000, "workload_time")
    return proof

ISSUER_CHECKS = dict(broker="denied", issuer="denied", partition="unavailable",
                     stale_head="denied", term="denied", rollback="denied")


def failover(proof, renewal, cluster, drained):
    require(isinstance(proof, dict) and set(proof) == {
        "schema", "epoch", "cluster", "ttl", "terms", "history", "takeover_ms", "checks",
        "repair", "replay", "previous", "active", "revisions", "after",
    }, "issuer_shape")
    require(all(type(proof[k]) is int and proof[k] == v for k,v in
                dict(schema=1, epoch=renewal["epoch"], ttl=8).items())
            and proof["cluster"] == cluster and proof["revisions"] == [5]*3
            and all(type(n) is int for n in proof["revisions"]), "issuer_binding")
    require(proof["checks"] == ISSUER_CHECKS, "issuer_refusals")
    current = proof["active"]
    past = {pin for group in ("after", "previous", "active") for pin in renewal[group].values()}
    require(proof["previous"] == renewal["active"] and proof["after"] == renewal["after"]
            and isinstance(current, dict) and set(current) == set(renewal["active"])
            and all(hex_id(v) and v not in past for v in current.values())
            and len(set(current.values())) == 5 and proof["replay"] == current["east"],
            "issuer_continuity")
    history, terms = proof["history"], proof["terms"]
    require(isinstance(history, list) and len(history) == 5
            and all(isinstance(row, list) and len(row) == 2 and hex_id(row[0])
                    and row[0] != "0"*64 and type(row[1]) is int for row in history)
            and len({row[0] for row in history}) == 5 and history[1][0] == proof["repair"]
            and isinstance(terms, list) and len(terms) == 3 and all(type(t) is int for t in terms),
            "issuer_history")
    a,b,c,d,e = (row[1] for row in history)
    require(drained < a < terms[0] < b < terms[1] < terms[2] < c < d < e < 2**63,
            "issuer_order")
    times = proof["takeover_ms"]
    require(isinstance(times, list) and len(times) == 2 and
            all(type(ms) is int and 0 < ms <= 60000 for ms in times), "issuer_time")
    return proof
