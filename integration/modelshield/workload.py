"""Single-writer host issuer for the isolated consensus deployment."""

import hashlib
import hmac
import json
import os
import secrets
import select
import threading
import tempfile
import http.client
from concurrent.futures import ThreadPoolExecutor
import shutil
import subprocess
import time

from identity import SIDES, authority, issue, replace
from rollout import SLOTS
from run import check


def publish(path, value):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".publish-", delete=False) as f:
        try:
            f.write(value)
            f.flush()
            os.fsync(f.fileno())
            os.replace(f.name, path)
        finally:
            if os.path.exists(f.name):
                os.unlink(f.name)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Issuer:
    lifetime = 900
    renew_before = 300
    grace = 12

    def __init__(self, pool, signers):
        self.pool = pool
        self.home = pool.root / "issuance"
        self.home.mkdir(mode=0o700)
        self.clients = authority(self.home, "data-clients")
        self.servers = authority(self.home, "data-servers")
        self.pending = None
        self.retiring = None
        self.failures = 0
        self.revision = 1
        self.updates = {slot: secrets.token_hex(32).encode() for slot in SLOTS}
        # Dedicated trust domain for each broker and its software vault.
        for side in SIDES:
            vault = pool.pki / ("vault-" + side)
            broker = pool.pki / ("broker-" + side) / "data"
            ca = authority(signers, "custody-" + side)
            host = "vault-" + side
            issue(ca, vault, "server", host, "DNS:" + host, "serverAuth")
            pin = issue(
                ca,
                broker,
                "client",
                "issuer-" + side,
                "URI:urn:broker:" + side,
                "clientAuth",
            )
            replace(vault / "broker.pin", pin)
            shutil.copy(ca.with_suffix(".crt"), vault / "brokers.crt")
            shutil.copy(ca.with_suffix(".crt"), broker / "servers.crt")
            self.edge(side).mkdir(mode=0o700)
            shutil.copy(
                self.servers.with_suffix(".crt"), self.edge(side) / "servers.crt"
            )
            replace(self.edge(side) / "renewal_failures", "0")

    def edge(self, side):
        return self.pool.pki / ("gateway-" + side) / "data"

    def replica(self, slot):
        return self.pool.pki / ("replica-" + slot) / "update"

    @classmethod
    def resume(cls, pool, state):
        """Restore without bootstrapping any CA, gateway, slot or signing key."""
        self = cls.__new__(cls)
        self.pool = pool
        self.home = pool.root / "issuance"
        self.clients = self.home / "data-clients"
        self.servers = self.home / "data-servers"
        self.revision = state["revision"]
        self.active = state["active"]
        self.updates = {k: v.encode("ascii") for k, v in state["updates"].items()}
        return self

    def mint(self):
        # All identities come from the registered topology, never from caller CSRs.
        serial = secrets.token_hex(12)
        folder = self.home / serial
        now = int(time.time())
        window = (now - 5, now + self.lifetime)
        result = dict(expires=window[1], leaves={})
        try:
            for slot, host in SLOTS.items():
                dest = folder / slot
                pin = issue(
                    self.servers,
                    dest,
                    "server",
                    host + "-" + serial,
                    "DNS:" + host + ",IP:127.0.0.1",
                    "serverAuth",
                    window=window,
                )
                result[slot] = dict(
                    pin=pin,
                    cert=(dest / "server.crt").read_text(),
                    key=(dest / "server.key").read_text(),
                )
            for side in SIDES:
                dest = folder / side
                pin = issue(
                    self.clients,
                    dest,
                    "client",
                    "edge-" + side + "-" + serial,
                    "URI:urn:edge:" + side,
                    "clientAuth",
                    window=window,
                )
                (dest / "expires").write_text(str(window[1]))
                result[side] = (
                    pin,
                    dict(
                        side=side,
                        start=window[0],
                        expires=window[1],
                        keys={slot: secrets.token_hex(32) for slot in SLOTS},
                    ),
                )
                result["leaves"][side] = {
                    name: (dest / name).read_text("ascii")
                    for name in ("client.key", "client.crt", "expires")
                }
            return result
        finally:
            if folder.exists():
                shutil.rmtree(folder)

    def envelope(self, slot, revision, current, prior=None):
        identities = []
        for generation in (current, prior):
            if generation:
                for side in SIDES:
                    pin, material = generation[side]
                    identities.append(
                        dict(side=side, pin=pin, key=material["keys"][slot])
                    )
        raw = json.dumps(
            dict(
                slot=slot,
                revision=revision,
                cert=current[slot]["cert"],
                key=current[slot]["key"],
                prior=prior[slot]["pin"] if prior else "",
                clients=identities,
            ),
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        return hmac.digest(self.updates[slot], raw, hashlib.sha256) + raw

    def rings(self, current, prior=None):
        for side in SIDES:
            ring = dict(
                generation[side] for generation in (current, prior) if generation
            )
            publish(
                self.pool.pki / ("vault-" + side) / "ring", json.dumps(ring).encode()
            )

    def select_side(self, side, current):
        pin = current[side][0]
        folder = self.edge(side) / pin
        folder.mkdir(mode=0o700, exist_ok=True)
        for name in ("client.key", "client.crt", "expires"):
            data = current["leaves"][side][name].encode("ascii")
            if not (folder / name).exists() or (folder / name).read_bytes() != data:
                publish(folder / name, data)
        publish(self.edge(side) / "current", pin.encode("ascii"))

    def select(self, current):
        for side in SIDES:
            self.select_side(side, current)

    def bootstrap(self):
        self.active = self.mint()
        self.schedule()
        for slot, key in self.updates.items():
            target = self.replica(slot)
            publish(target.parent / "update.key", key)
            publish(target, self.envelope(slot, self.revision, self.active))
        self.rings(self.active)
        self.select(self.active)

    def publish_replicas(self, current, prior=None):
        for slot in SLOTS:
            # In-place writes keep the pre-opened descriptor valid under seccomp.
            with self.replica(slot).open("wb") as f:
                f.write(self.envelope(slot, self.revision + 1, current, prior))
                f.flush()
                os.fsync(f.fileno())
        self.confirm(current, self.revision + 1, prior is not None)

    def confirm(self, current, revision, overlap):
        states = observe(self.pool)
        for slot in SLOTS:
            row = states[slot]
            check(
                row["revision"] == revision
                and row["overlap"] == overlap
                and row["server"] == current[slot]["pin"] == row["handshake"],
                "missing workload ack",
            )
        return states

    def reconcile(self, now=None):
        # Inject only scheduler time in tests. TLS and grant clocks are always real.
        now = time.monotonic() if now is None else now
        try:
            if self.retiring:
                if now < self.retire_at:
                    return "overlap"
                self.rings(self.active)
                self.publish_replicas(self.active)
                for side in SIDES:
                    path = self.edge(side) / self.retiring[side][0]
                    if path.exists():
                        shutil.rmtree(path)
                self.retiring = None
                self.completed_ms = max(
                    1, (time.monotonic_ns() - self.rotation_start) // 1_000_000
                )
                self.revision += 1
                return "retired"
            if not self.pending:
                remaining = self.active["expires"] - time.time()
                if remaining > self.renew_before and now < self.due:
                    return "current"
                self.pending = self.mint()
            self.rotation_start = time.monotonic_ns()
            self.publish_replicas(self.pending, self.active)
            self.rings(self.pending, self.active)
            self.select(self.pending)
            self.switched_ms = max(
                1, (time.monotonic_ns() - self.rotation_start) // 1_000_000
            )
            self.retiring, self.active, self.pending = self.active, self.pending, None
            self.revision += 1
            self.retire_at = time.monotonic() + self.grace
            self.schedule()
            return "switched"
        except (OSError, subprocess.SubprocessError, RuntimeError, ValueError):
            self.failures += 1
            for side in SIDES:
                replace(self.edge(side) / "renewal_failures", str(self.failures))
            raise

    def schedule(self):
        self.due = time.monotonic() + max(
            0, self.active["expires"] - time.time() - self.renew_before
        )

    def run(self, stop):
        while not stop.is_set():
            try:
                self.reconcile()
            except (OSError, subprocess.SubprocessError, RuntimeError, ValueError):
                pass
            stop.wait(1)


OBSERVE = """
from app.data_plane import client
import http.client,hashlib,json,sys
ctx=client()
result={}
for slot,host in json.loads(sys.argv[1]).items():
    c=http.client.HTTPSConnection(host,8080,context=ctx,timeout=4)
    c.connect()
    digest=hashlib.sha256(c.sock.getpeercert(binary_form=True)).hexdigest()
    c.request("GET","/workloadz")
    r=c.getresponse()
    if r.status != 200:
        raise RuntimeError("no workload acknowledgement")
    result[slot]=dict(json.load(r),handshake=digest)
    c.close()
print(json.dumps(result))
"""


def observe(pool):
    return json.loads(
        subprocess.check_output(
            ["docker", "exec", pool.front, "python", "-c", OBSERVE, json.dumps(SLOTS)],
            text=True,
            timeout=20,
        )
    )


# Test issuer access from the actual broker network without returning the grant.
SIGN = """
from app.data_plane import Binding, issue
import asyncio,sys
async def run():
    try:
        await issue("east",1,"a",Binding(credential=sys.argv[1],manifest="1"*64,
            request_id="invalid-boot",boot="0"*64,digest="2"*64,timeout=1))
        print("active")
    except ValueError:
        print("denied")
asyncio.run(run())
"""

# The old SSLContext stays in this process even after its generation is deleted.
PERSIST = """
from app.data_plane import ROOT, context
import http.client, select, sys
folder=ROOT/sys.argv[1]
ctx=context(ROOT,folder/"client.crt",folder/"client.key")
def open_tls():
    c=http.client.HTTPSConnection("modelshield-c",8080,context=ctx,timeout=5)
    c.connect()
    return c
def get(c, expected=None):
    c.request("GET","/releasez")
    if expected is not None and c.sock is not expected:
        raise RuntimeError("request did not use the original transport")
    response=c.getresponse()
    response.read()
    return response.status
c=open_tls()
original=c.sock
if get(c)!=200:
    raise RuntimeError("old identity lost during overlap")
print("ready",flush=True)
denial=None
while not select.select([sys.stdin],[],[],.7)[0]:
    status=get(c,original)
    if status==403:
        denial=status
        break
    if status!=200:
        raise RuntimeError("unexpected response during grace")
if sys.stdin.readline().strip()!="retired":
    raise RuntimeError("aborted")
# Closing the connection AFTER sending the 403 is allowed.
print(denial or get(c,original), get(open_tls()), "same_socket")
"""


def exercise(pool, epoch, record):
    import dataplane
    from run import capture, inspect

    issuer = pool.issuer
    east = pool.ids["control-east"]
    vault = pool.ids["vault-east"]
    prior = issuer.active
    old_pin = prior["east"][0]
    update = issuer.replica("c")
    baseline = update.read_bytes()
    issuer.confirm(prior, 1, False)
    check(issuer.reconcile() == "current", "renewed before deadline")
    for side in SIDES:
        broker = pool.pki / ("broker-" + side) / "data"
        check(
            {p.name for p in broker.iterdir()}
            == {"client.key", "client.crt", "servers.crt"}
            and not (issuer.edge(side) / "ring").exists(),
            "key custody",
        )
    # Prove continuity of all processes across the live change.
    processes = [
        *pool.engines.values(),
        pool.front,
        pool.ids["gateway-west"],
        east,
        pool.ids["control-west"],
    ]

    def started():
        return [inspect(cid)["State"]["StartedAt"] for cid in processes]

    def signer(pin):
        return capture("docker", "exec", east, "python", "-c", SIGN, pin)

    def rejected():
        before = issuer.failures
        try:
            issuer.reconcile()
        except (subprocess.CalledProcessError, ValueError):
            check(issuer.failures == before + 1, "missing failure telemetry")
            return
        raise ValueError("fault admitted")

    started_at = started()
    boot = {k: dataplane.remote(pool, k, "verify")["boot"] for k in SLOTS}
    checks = {}
    issuer.due = time.monotonic()
    authority_key = issuer.servers.with_suffix(".key")
    offline = issuer.home / "offline"
    authority_key.rename(offline)
    try:
        rejected()
        record("east", "issuer_down", "v2")
    finally:
        offline.rename(authority_key)
    # An interrupted rollout leaves two acknowledged replicas and one unchanged.
    secret = issuer.updates["c"]
    issuer.updates["c"] = secrets.token_hex(32).encode()
    try:
        rejected()
    finally:
        issuer.updates["c"] = secret
    partial = observe(pool)
    checks["partial"] = [partial[k]["revision"] for k in SLOTS]
    check(
        issuer.pending
        and issuer.active is prior
        and (issuer.edge("east") / "current").read_text() == old_pin,
        "early selection",
    )
    record("west", "partial_update", "v2")
    # Even an authenticated, higher revision cannot install a mismatched TLS key.
    broken = dict(issuer.pending)
    broken["c"] = dict(broken["c"], key=broken["a"]["key"])
    update.write_bytes(issuer.envelope("c", 9, broken))
    checks["mismatch"] = observe(pool)["c"]["revision"]
    expired = issuer.home / "expired"
    issue(
        issuer.servers,
        expired,
        "server",
        "expired-replica",
        "DNS:" + SLOTS["c"] + ",IP:127.0.0.1",
        "serverAuth",
        days=-1,
    )
    broken["c"] = dict(
        cert=(expired / "server.crt").read_text(),
        key=(expired / "server.key").read_text(),
    )
    update.write_bytes(issuer.envelope("c", 10, broken))
    checks["expired"] = observe(pool)["c"]["revision"]
    shutil.rmtree(expired)
    update.write_bytes(baseline)
    previous = issuer.pending
    stop = threading.Event()
    with ThreadPoolExecutor(max_workers=2) as threads:
        active = threads.submit(pool.request, "east", 128)
        pool.probe("c", "busy")
        worker = threads.submit(issuer.run, stop)
        try:
            deadline = time.monotonic() + 20
            while issuer.revision < 2 and time.monotonic() < deadline:
                time.sleep(0.02)
            check(
                issuer.revision == 2 and issuer.active is previous,
                "renewal did not resume",
            )
            switch_ms = issuer.switched_ms
            issuer.confirm(issuer.active, 2, True)
            new_pin = issuer.active["east"][0]
            check(signer(old_pin) == signer(new_pin) == "active", "incomplete overlap")
            # Hold the old client on the new server, then check it on the
            # original TLS session and a fresh handshake after revocation.
            with subprocess.Popen(
                ["docker", "exec", "-i", pool.front, "python", "-c", PERSIST, old_pin],
                text=True,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
            ) as proc:
                try:
                    check(
                        select.select([proc.stdout], [], [], 8)[0]
                        and proc.stdout.readline().strip() == "ready",
                        "overlap failed",
                    )
                    record("east", "inflight_rotation", "v2", active.result(timeout=25))
                    record("east", "new_gateway", "v2")
                    record("west", "peer_gateway", "v2")
                    deadline = time.monotonic() + 35
                    while issuer.revision < 3 and time.monotonic() < deadline:
                        time.sleep(0.06)
                    check(issuer.revision == 3, "retirement stalled")
                    elapsed_ms = issuer.completed_ms
                    out, _ = proc.communicate("retired\n", timeout=8)
                    check(proc.returncode == 0, "stale session check failed")
                    checks["stale"] = out.strip().split()
                finally:
                    if proc.poll() is None:
                        proc.kill()
        finally:
            stop.set()
            worker.result(timeout=25)
    checks["retired_signer"] = signer(old_pin)
    checks["active_signer"] = signer(new_pin)
    current = update.read_bytes()
    update.write_bytes(baseline)
    checks["rollback"] = observe(pool)["c"]["revision"]
    update.write_bytes(current)
    final = issuer.confirm(issuer.active, 3, False)
    check(final["c"]["refusals"] >= 4, "missing update denials")
    # Use the current certificate with an old key and an otherwise valid transcript.
    live = dataplane.remote(pool, "c", "verify")
    wrong = dataplane.packet(pool, "c", live, stale=prior["east"][1])
    checks["stale_key"] = dataplane.remote(pool, "c", "foreign", **wrong)
    record("east", "retirement", "v2")
    check(
        started_at == started()
        and all(dataplane.remote(pool, k, "verify")["boot"] == boot[k] for k in SLOTS),
        "workload restarted",
    )
    capture("docker", "stop", "-t", "2", vault)
    try:
        record("east", "vault_offline", "runtime_untrusted")
        record("west", "vault_isolation", "v2")
    finally:
        capture("docker", "start", vault)
    deadline = time.monotonic() + 15
    while signer(new_pin) != "active":
        check(time.monotonic() < deadline, "vault did not recover")
        time.sleep(0.2)
    record("east", "vault_restored", "v2")
    conn = http.client.HTTPConnection("127.0.0.1", pool.ports["gateway"], timeout=6)
    try:
        conn.request("GET", "/metrics")
        response = conn.getresponse()
        metrics = {
            name: int(number)
            for name, number in (
                line.split()
                for line in response.read().decode().splitlines()
                if line.startswith("securellm_workload_")
            )
        }
        check(
            response.status == 200
            and metrics["securellm_workload_expiry_seconds"] == issuer.active["expires"]
            and metrics["securellm_workload_renewal_failures_total"] == 2
            and metrics["securellm_workload_permit_failures_total"] >= 1,
            "workload metrics",
        )
    finally:
        conn.close()
    check(pool.control("east", "current") == epoch, "model drift")
    for cid in (*processes, vault, pool.ids["vault-west"]):
        raw = subprocess.check_output(
            ["docker", "logs", cid], stderr=subprocess.STDOUT, timeout=10
        )
        check(
            b"PRIVATE KEY" not in raw
            and b"ms1." not in raw
            and not any(
                key.encode() in raw
                for gen in (prior, issuer.active)
                for side in SIDES
                for key in gen[side][1]["keys"].values()
            ),
            "sensitive workload log",
        )

    def pins(gen):
        return {**{k: gen[k]["pin"] for k in SLOTS}, **{s: gen[s][0] for s in SIDES}}

    return dict(
        schema=1,
        epoch=epoch,
        previous=pins(prior),
        active=pins(issuer.active),
        checks=checks,
        failures=issuer.failures,
        switch_ms=switch_ms,
        retired_ms=elapsed_ms,
        ttl=issuer.lifetime,
        grace=issuer.grace,
        revisions=[final[k]["revision"] for k in SLOTS],
        boot=boot,
        after={k: dataplane.remote(pool, k, "verify")["boot"] for k in SLOTS},
    )
