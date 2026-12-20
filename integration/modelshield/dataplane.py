"""Private inference channel. Only the external drill controller can provision keys."""

import hashlib
import hmac
import json
import secrets
import shutil
import subprocess
import time

from rollout import CHAT, SLOTS
from run import capture, check, inspect, logs, runtime_policy


def prepare(pool, signers):
    from identity import authority, issue

    clients, servers = [authority(signers, "data-" + role) for role in ("clients", "servers")]
    layout = json.loads(pool.layout.read_text())
    for slot, host in SLOTS.items():
        target = pool.pki / ("replica-" + slot)
        issue(servers, target, "server", host, "DNS:" + host + ",IP:127.0.0.1", "serverAuth")
        issue(clients, target, "probe", "probe-" + slot, "URI:urn:probe:" + slot, "clientAuth")
        shutil.copy(clients.with_suffix(".crt"), target / "clients.crt")
        shutil.copy(servers.with_suffix(".crt"), target / "servers.crt")
        service = layout["services"][host]
        service["command"].extend(["--data-slot", slot])
        service["volumes"].append(dict(type="bind", target="/channel", source=str(target),
                                       read_only=True, bind=dict(create_host_path=False)))
        service["healthcheck"] = dict(test=["CMD", "/bin/modelshield-server", "--probe-tls",
                                            "ready", "8080"], interval="5s", timeout="3s", retries=5)
    limited = pool.pki / "limited"
    limited.mkdir(mode=0o700)
    replica = pool.pki / "replica-c"
    for name in ("probe.crt", "probe.key", "servers.crt"):
        shutil.copy(replica / name, limited / name)
    pool.layout.write_text(json.dumps(layout))
    for side in ("east", "west"):
        edge = pool.pki / ("gateway-" + side) / "data"
        pin = issue(clients, edge, "client", "edge-" + side, "URI:urn:edge:" + side, "clientAuth")
        shutil.copy(servers.with_suffix(".crt"), edge / "servers.crt")
        broker = pool.pki / ("broker-" + side) / "data"
        broker.mkdir(mode=0o700)
        (broker / "client.pin").write_text(pin)
        for slot in SLOTS:
            target = pool.pki / ("replica-" + slot)
            key = broker / (slot + ".key")
            key.write_text(secrets.token_hex(32))
            key.chmod(0o600)
            shutil.copy(key, target / (side + ".key"))
            (target / (side + ".pin")).write_text(pin)


# stdin only. Do not put capabilities into docker arguments or logs.
REMOTE = r"""
import http.client, json, ssl, sys, time
from app.data_plane import client
x = json.load(sys.stdin)
host, mode = x["host"], x["mode"]
ctx = client()

def connect():
    return http.client.HTTPSConnection(host, 8080, context=ctx, timeout=18)

def ask(path, body=None, headers=None, duplicate=False):
    conn = connect()
    try:
        if duplicate:
            conn.putrequest("POST",path)
            for k,v in headers.items():
                conn.putheader(k,v)
            conn.putheader("X-ModelShield-Grant", headers["X-ModelShield-Grant"])
            conn.putheader("Content-Length", str(len(body)))
            conn.endheaders(body.encode())
        else:
            conn.request("GET" if body is None else "POST",path,body,headers or {})
        reply = conn.getresponse()
        return reply.status, json.loads(reply.read()), reply.getheader("X-ModelShield-Manifest")
    finally:
        conn.close()

def probe():
    end = time.monotonic() + (90 if mode == "verify" else 10)
    while time.monotonic() < end:
        try:
            code, ready, _ = ask("/readyz")
            if ready["status"] == "failed":
                raise RuntimeError("replica failed")
            if (code == 200 and mode == "idle" and not ready["busy"]) or (mode == "busy" and ready["busy"]):
                return mode
            if code == 200 and mode == "verify" and not ready["busy"]:
                runtime = ask("/runtimez")[1]
                if runtime["checks"] >= 2 and runtime["status"] == "verified":
                    return ask("/releasez")[1]
        except OSError:
            pass
        time.sleep(.08)
    raise TimeoutError(mode)

chat = "/v1/chat/completions"
def post(headers, body=None, duplicate=False):
    return ask(chat, body or x["body"], headers, duplicate)[0]

def refusals():
    from concurrent.futures import ThreadPoolExecutor
    from app.control_tls import client as broker_client

    def control(path):
        conn = http.client.HTTPSConnection("control-east",8090,timeout=5,context=broker_client())
        try:
            conn.request("POST",path,json.dumps(x["ticket"]),{"Content-Type":"application/json"})
            reply = conn.getresponse()
            return reply.status, json.loads(reply.read())
        finally:
            conn.close()

    before = ask("/readyz")[1]["attempts"]
    status, result = control("/permit")
    if status != 200:
        raise RuntimeError("permit unavailable")
    h = x["headers"]
    name = "X-ModelShield-Grant"
    token = result["grant"]
    auth = h | {name: token}
    checks = dict(
        duplicate_permit=control("/permit")[0], missing=post(h),
        altered_body=post(auth, x["body"] + " "),
        altered_id=post(auth | {"X-Request-ID": "changed"}),
        altered_timeout=post(auth | {"X-Timeout-Ms": "1"}),
        altered_epoch=post(auth | {name: token.replace(".east.", ".east.9")}),
        duplicate_header=post(auth, duplicate=True),
        expired=post(h | {name:x["expired"]}), wrong_boot=post(h | {name:x["other"]}),
        wrong_manifest=post(auth | {"X-ModelShield-Manifest": "0"*64}))
    with ThreadPoolExecutor(max_workers=2) as workers:
        race = sorted(workers.map(post, [auth, auth]))
    checks["replay"] = post(auth)
    return [checks, race, ask("/readyz")[1]["attempts"] - before]

def benchmark():
    def measure(conn):
        start = time.perf_counter_ns()
        conn.request("GET", "/readyz")
        response = conn.getresponse()
        response.read()
        duration = (time.perf_counter_ns() - start + 999)//1000
        if response.status != 200 or conn.sock.version() != "TLSv1.3" or conn.sock.session_reused:
            raise RuntimeError("unexpected TLS session")
        return duration
    reuse, fresh = [], []
    warm = connect()
    measure(warm)
    original = warm.sock
    for i in range(20):
        cold = connect()
        fresh.append(measure(cold))
        cold.close()
        reuse.append(measure(warm))
        if warm.sock is not original:
            raise RuntimeError("connection dropped")
    warm.close()
    return dict(fresh=fresh, reused=reuse)

def unauthenticated():
    for test in ("plaintext","missing_cert","tls12","wrong_name"):
        if test == "plaintext":
            conn = http.client.HTTPConnection(host,8080,timeout=4)
        else:
            bare = ssl.create_default_context(cafile="/identity/data/servers.crt")
            if test == "tls12":
                bare.maximum_version = ssl.TLSVersion.TLSv1_2
                bare.load_cert_chain("/identity/data/client.crt","/identity/data/client.key")
            if test == "wrong_name":
                import socket
                with socket.create_connection((host,8080),timeout=4) as sock:
                    try:
                        ctx.wrap_socket(sock,server_hostname="modelshield-b")
                    except ssl.SSLCertVerificationError as e:
                        if e.verify_code == 62:
                            continue
                        raise
                    raise RuntimeError("wrong SAN accepted")
            conn = http.client.HTTPSConnection(host,8080,context=bare,timeout=4)
        try:
            conn.request("GET","/readyz")
            conn.getresponse()
        except (ConnectionResetError, http.client.RemoteDisconnected, ssl.SSLError):
            continue
        finally:
            conn.close()
        raise RuntimeError("unexpected response")
    return dict(plaintext="refused", missing_cert="refused", tls12="refused", wrong_name="mismatch")

def run():
    if mode == "tls":
        return unauthenticated()
    if mode == "benchmark":
        return benchmark()
    if mode == "negative":
        return refusals()
    if mode == "foreign":
        return post(x["headers"])
    if mode == "canary":
        h = x["headers"]
        bad = post(h | {"X-ModelShield-Manifest":"0"*64})
        code, result, pin = ask(chat, x["body"], h)
        return [bad, code, bool(result.get("choices")), pin]
    return probe()
"""


def remote(pool, slot, mode, *, west=False, **kwargs):
    cid = pool.ids["gateway-west"] if west else pool.front
    return json.loads(subprocess.check_output(
        ["docker", "exec", "-i", cid, "python", "-c", REMOTE + "\nprint(json.dumps(run()))"],
        text=True, input=json.dumps(dict(host=SLOTS[slot], mode=mode, **kwargs)), timeout=110))


def packet(pool, slot, release, *, age=0, boot=None):
    # Privileged offline canary for staged replicas before publication.
    material = pool.pki / "broker-east" / "data"
    body = json.dumps(dict(model="modelshield-local", max_tokens=4,
                           messages=[dict(role="user", content="Describe rain.")]))
    rid = "drill-" + secrets.token_hex(12)
    head = f"ms1.east.1.{int(time.time()) - age}.{secrets.token_hex(32)}"
    data = "\n".join((head, "POST", CHAT, slot, boot or release["boot"], release["manifest"],
                      (material / "client.pin").read_text(), rid, "15000",
                      hashlib.sha256(body.encode()).hexdigest()))
    tag = hmac.digest((material / (slot + ".key")).read_bytes(), data.encode(), "sha256").hex()
    headers = {"Content-Type": "application/json", "X-Request-ID": rid, "X-Timeout-Ms": "15000",
               "X-ModelShield-Manifest": release["manifest"], "X-ModelShield-Grant": head + "." + tag}
    return dict(body=body, headers=headers)


def probe(pool, slot, mode, release):
    result = remote(pool, slot, mode)
    if mode != "verify":
        check(result == mode, "replica state")
        return
    check(result["manifest"] == release["manifest"], "unexpected release")
    check(remote(pool, slot, "canary", **packet(pool, slot, result)) ==
          [503, 200, True, result["manifest"]], "TLS canary")
    cid = pool.engines[slot]
    info = inspect(cid)
    runtime_policy.inspect_container(info, frozen=True, secure=True)
    mount, = [m for m in info["Mounts"] if m["Destination"] == "/channel"]
    check(mount["Source"] == str(pool.pki / ("replica-" + slot)), "wrong channel")
    runtime_policy.checkpoints(logs(cid))


def exercise(pool, epoch, release):
    live = remote(pool, "c", "verify")
    check(live["manifest"] == release["manifest"], "wrong published manifest")
    tls = remote(pool, "c", "tls")
    from identity import isolated

    script = """
import http.client,ssl
ctx=ssl.create_default_context(cafile="/identity/servers.crt")
ctx.load_cert_chain("/identity/probe.crt","/identity/probe.key")
for path in ("/readyz","/releasez","/v1/chat/completions"):
    c=http.client.HTTPSConnection("modelshield-c",8080,context=ctx,timeout=4)
    c.request("GET" if path.endswith("z") else "POST",path)
    r=c.getresponse()
    r.read()
    print(r.status)
    c.close()
"""
    limited = capture(*isolated(pool, "limited", "python", "-I", "-c", script, network="backend"))
    tls["probe"] = limited.splitlines()
    old = remote(pool, "a", "verify")
    cross = remote(pool, "b", "foreign", **packet(pool, "a", old))
    peer = remote(pool, "c", "foreign", west=True, **packet(pool, "c", live))
    # Same authenticated gateway, active epoch, real held ticket and real issuer.
    nonce = secrets.token_hex(32)
    check(pool.ticket("east", "claim", epoch, "c", nonce), "missing drill reservation")
    request = packet(pool, "c", live)
    headers = request["headers"]
    name = "X-ModelShield-Grant"
    del headers[name]
    rid = headers["X-Request-ID"]
    binding = dict(request_id=rid, timeout=15000, boot=live["boot"], manifest=live["manifest"],
                   digest=hashlib.sha256(request["body"].encode()).hexdigest())
    ticket = dict(epoch=epoch, slot="c", nonce=nonce, binding=binding)
    checks, race, attempts = remote(pool, "c", "negative", ticket=ticket, **request,
        expired=packet(pool, "c", live, age=30)["headers"][name],
        other=packet(pool, "c", live, boot="0"*64)["headers"][name])
    check(pool.ticket("east", "release", epoch, "c", nonce), "grant cleanup failed")
    checks.update(other_gateway=peer, other_replica=cross)
    generated = [row for row in logs(pool.engines["c"]) if row.get("event") == "generation"
                 and row["request_id"] == rid]
    check(len(generated) == 1 and generated[0]["status"] == "ok", "generation count")
    for cid in (*pool.engines.values(), *[pool.ids[k] for k in ("gateway", "gateway-west",
                                                               "control-east", "control-west")]):
        raw = subprocess.check_output(["docker", "logs", cid], stderr=subprocess.STDOUT, timeout=10)
        check(b"ms1.east." not in raw and b"ms1.west." not in raw, "grant logged")
    samples = remote(pool, "c", "benchmark")
    p95 = {k: sorted(v)[18] for k, v in samples.items()}
    proof = dict(schema=1, revision=epoch, manifest=live["manifest"], protocol="TLSv1.3",
                 transport_negatives=tls, checks=checks, race=race, attempts=attempts,
                 ready_us=samples, p95_us=p95)
    return runtime_policy.data_plane(proof, epoch, live["manifest"])
