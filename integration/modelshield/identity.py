"""Ephemeral issuance and scoped administration for one isolated Compose drill."""

import hashlib
import http.client
import json
import secrets
import select
import shutil
import ssl
import subprocess
import time

from rollout import elapsed
from run import capture, check

SIDES = ("east", "west")
NODES = ("kv1", "kv2", "kv3")


def replace(path, text):
    staged = path.with_name("." + path.name)
    staged.write_text(text, encoding="ascii")
    staged.replace(path)


def openssl(*args):
    subprocess.run(["openssl", *args], check=True, timeout=10, stdout=subprocess.DEVNULL,
                   stderr=subprocess.PIPE)


def authority(folder, name):
    base = folder / name
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-days", "2", "-subj", "/CN=lab-" + name, "-keyout", base.with_suffix(".key"),
            "-out", base.with_suffix(".crt"), "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    return base


def issue(ca, dest, name, cn, san, usage, days=1, *, window=None):
    dest.mkdir(exist_ok=True, mode=0o700, parents=True)
    key, cert = dest / (name + ".key"), dest / (name + ".crt")
    csr, ext = ca.parent / "request", ca.parent / "extensions"
    ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                   f"extendedKeyUsage={usage}\nsubjectAltName={san}\n")
    openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", key, "-out", csr, "-subj", "/CN=" + cn)
    key.chmod(0o600)
    if days < 0 or window:
        begin, end = window or (946684800, 946771200)
        def stamp(t):
            return time.strftime("%y%m%d%H%M%SZ", time.gmtime(t))
        # OpenSSL 3.0 and later accept explicit validity dates through ca.
        config = ca.parent / "ca.conf"
        db = ca.parent / "index"
        db.touch()
        (ca.parent / "serial").write_text("01\n")
        config.write_text(f"[ca]\ndefault_ca=local\n[local]\ndatabase={db}\nserial={ca.parent}/serial\n"
                          f"new_certs_dir={ca.parent}\ndefault_md=sha256\n"
                          "policy=names\n[names]\ncommonName=supplied\n")
        openssl("ca", "-config", config, "-batch", "-rand_serial", "-notext", "-in", csr,
                "-cert", ca.with_suffix(".crt"), "-keyfile", ca.with_suffix(".key"),
                "-startdate", stamp(begin), "-enddate", stamp(end),
                "-extfile", ext, "-out", cert)
    else:
        openssl("x509", "-req", "-in", csr, "-CA", ca.with_suffix(".crt"),
            "-CAkey", ca.with_suffix(".key"), "-set_serial", str(secrets.randbits(126)+1),
            "-days", str(days), "-extfile", ext, "-out", cert)
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()


def prepare(pool):
    directory = pool.root / "pki"
    directory.mkdir(mode=0o700)
    pool.pki = directory
    pool.env["MS_PKI"] = str(directory)
    instance = pool.env["MS_TRUST_INSTANCE"]
    pool.prefix = f"/modelshield/v1/{instance}/{pool.model}/"
    signers = directory / "issuers"
    signers.mkdir(mode=0o700)
    edge, kv, peer, foreign = [authority(signers, n) for n in ("edge", "kv", "peer", "foreign")]
    servers = {name: authority(signers, name) for name in ("east", "west", "replacement")}
    for host in NODES:
        dest = directory / host
        issue(kv, dest, "kv", host, "DNS:" + host, "serverAuth,clientAuth")
        issue(peer, dest, "peer", host, "DNS:" + host, "serverAuth,clientAuth")
        shutil.copy(peer.with_suffix(".crt"), dest / "peer-ca.crt")
    for role in ("root", "broker-east", "broker-west", "operator-east", "operator-west", "issuer-east", "issuer-west"):
        issue(kv, directory / role, "kv", role, "URI:urn:modelshield:" + role, "clientAuth")
    for role in (*NODES, "root", "broker-east", "broker-west", "operator-east", "operator-west", "issuer-east", "issuer-west"):
        shutil.copy(kv.with_suffix(".crt"), directory / role / "kv-ca.crt")
    pool.pins = {}
    for side in SIDES:
        broker = directory / ("broker-" + side)
        host = "control-" + side
        for generation in ((side, "replacement") if side == "east" else (side,)):
            staged = directory / ("server-" + generation)
            cert = issue(servers[generation], staged, "server", host, "DNS:" + host, "serverAuth")
            pool.pins["server-" + generation] = cert
            shutil.copy(servers[generation].with_suffix(".crt"), directory / (generation + ".crt"))
            if generation == side:
                staged.rename(broker / cert)
                replace(broker / "current", cert)
        shutil.copy(edge.with_suffix(".crt"), broker / "ca.crt")
        client = directory / ("gateway-" + side)
        uri = f"URI:urn:modelshield:{instance}:gateway:{side}"
        for kind in (("initial", "next", "expired", "foreign") if side == "east" else ("west",)):
            folder = directory / kind
            pin = issue(foreign if kind == "foreign" else edge, folder, "client", "gateway-" + side,
                        uri, "clientAuth", -1 if kind == "expired" else 1)
            pool.pins[kind] = pin
            if kind in ("initial", "west"):
                client.mkdir(mode=0o700)
                shutil.copy(directory / (side + ".crt"), client / "ca.crt")
                shutil.copytree(folder, client / pin)
                replace(client / "current", pin)
                replace(broker / "accepted", pin)
    import dataplane
    dataplane.prepare(pool, signers)
    shutil.rmtree(signers)


# Only the temporary bootstrap container receives the root credential.
BOOTSTRAP = """
import subprocess,sys,time,json
prefix = sys.argv[1]
def call(*args):
    return subprocess.check_output(["/usr/local/bin/etcdctl", "--insecure-transport=false",
        "--endpoints=https://kv1:2379","--cacert=/identity/kv-ca.crt",
        "--cert=/identity/kv.crt","--key=/identity/kv.key","--command-timeout=4s", *args],
        timeout=8)
for i in range(10):
    try:
        call("endpoint","health")
        break
    except subprocess.CalledProcessError:
        time.sleep(.4)
else:
    sys.exit("no quorum")
call("user","add","root","--no-password")
call("user","grant-role","root","root")
for node, other in (("east","west"),("west","east")):
    for role in ("operator","broker","issuer"):
        name = role+"-"+node
        call("user","add",name,"--no-password")
        call("role","add",name)
        def grant(mode,path):
            call("role","grant-permission",name,mode,prefix+path,
                 *(["--prefix"] if path.endswith("/") else []))
        if role=="issuer":
            grant("read","release")
            grant("readwrite","identity/")
        elif role=="operator":
            for path in ("release","pending","controller","initialized","drained"):
                grant("readwrite",path)
            grant("read","held/")
        else:
            grant("read","release")
            grant("readwrite","held/"+node+"/")
            grant("read","held/"+other+"/")
        call("user","grant-role",name,name)
call("auth","enable")
if json.loads(call("auth","status","-w","json"))["enabled"] is not True:
    sys.exit("auth inactive")
print("enabled")
"""


def isolated(pool, role, *args, network="quorum", extra=()):
    return ["docker", "run", "--rm", "--read-only", "--cap-drop=ALL", "--pids-limit=96",
            "--security-opt=no-new-privileges", "--user", f"{pool.uid}:{pool.gid}",
            "--network", pool.project + "_" + network, "-v", f"{pool.pki / role}:/identity:ro",
            "-v", f"{pool.pki}/etcdctl:/usr/local/bin/etcdctl:ro", *extra, pool.tag, *args]


def bootstrap(pool):
    pool.compose("up", "-d", "--no-build", *NODES)
    member = pool.compose("ps", "-aq", "kv1")
    capture("docker", "cp", member + ":/usr/local/bin/etcdctl", pool.pki / "etcdctl")
    (pool.pki / "etcdctl").chmod(0o555)
    check(capture(*isolated(pool, "root", "python", "-I", "-c", BOOTSTRAP,
                            pool.prefix)) == "enabled", "RBAC not active")
    shutil.rmtree(pool.pki / "root")


def operator(pool, side, *args):
    check(side in SIDES, "invalid actor")
    env = [item for key in ("SECURELLM_TRUST_INSTANCE", "SECURELLM_MODEL_ID")
           for item in ("-e", key + "=" + pool.env["MS_" + key.removeprefix("SECURELLM_")])]
    extra = [*env, "-e", "CONTROL_NODE=" + side, "-v", f"{pool.root}/catalog:/catalog:ro"]
    return int(capture(*isolated(pool, "operator-" + side, "python", "-m", "app.coordination",
                                 *map(str, args), extra=extra)))


CTL = ["/usr/local/bin/etcdctl", "--insecure-transport=false", "--cacert=/identity/kv-ca.crt",
       "--cert=/identity/kv.crt", "--key=/identity/kv.key", "--command-timeout=4s"]


def members(pool):
    # endpoint status requires admin. Each linearizable Range includes the
    # serving member, cluster and Raft term without those extra privileges.
    rows = [json.loads(capture("docker", "exec", pool.ids["control-west"], *CTL,
                               "--endpoints=https://" + member + ":2379", "-w", "json",
                               "get", pool.prefix + "release", "--consistency=l"))["header"]
            for member in NODES]
    ids = [str(r["member_id"]) for r in rows]
    cluster = {str(r["cluster_id"]) for r in rows}
    terms = {int(r["raft_term"]) for r in rows}
    check(len(ids) == len(set(ids)) == 3 and len(cluster) == len(terms) == 1
          and min(terms) > 0, "wrong cluster")
    return dict(cluster=cluster.pop(), members=ids)

# A client fixture gets one test identity and a public root only.
PROBE = """
import http.client,ssl,sys,hashlib
mode=sys.argv[1]
ctx=ssl.create_default_context(cafile="/ca.crt")
ctx.minimum_version=ssl.TLSVersion.TLSv1_3
ctx.hostname_checks_common_name=False
if mode!="missing":
    ctx.load_cert_chain("/identity/client.crt","/identity/client.key")
conn=http.client.HTTPSConnection("control-east",8090,context=ctx,timeout=5)
def read():
    conn.request("GET","/current",headers={"X-Forwarded-Client-Cert":"gateway-east"})
    reply=conn.getresponse()
    reply.read()
    return reply.status
try:
    conn.connect()
    channel=conn.sock
    if channel.version()!="TLSv1.3":
        sys.exit("wrong protocol")
    if mode=="hostname":
        import socket
        try:
            with socket.create_connection(("control-east",8090),timeout=3) as raw:
                ctx.wrap_socket(raw,server_hostname="control-west")
        except ssl.SSLCertVerificationError as error:
            if error.verify_code!=62:
                raise
            print("hostname")
            sys.exit(0)
        sys.exit("wrong SAN accepted")
    if mode=="fingerprint":
        print(hashlib.sha256(channel.getpeercert(binary_form=True)).hexdigest())
        sys.exit(0)
    first=read()
    if mode=="persist":
        if first!=200:
            sys.exit("old generation not accepted")
        print("ready",flush=True)
        if sys.stdin.readline().strip()!="retired":
            sys.exit("missing rotation")
        second=read()
        if conn.sock is not channel:
            sys.exit("connection changed")
        print(second)
    else:
        print(first)
except ssl.SSLCertVerificationError as error:
    if mode!="old_anchor" or error.verify_code not in (20,21):
        raise
    print("unknown_issuer")
except (ssl.SSLError,ConnectionResetError,http.client.RemoteDisconnected,BrokenPipeError):
    if mode not in ("expired","foreign","missing"):
        raise
    print("tls_denied")
finally:
    conn.close()
"""


def probe(pool, role, mode):
    return isolated(pool, role, "python", "-I", "-c", PROBE, mode, network="east",
                    extra=["-i", "-v", f"{pool.pki}/gateway-east/ca.crt:/ca.crt:ro"])


def deny(pool, actor, *args):
    cmd = [*CTL, "--endpoints=https://kv1:2379", *args]
    result = subprocess.run(isolated(pool, actor, *cmd), timeout=15, capture_output=True)
    check(result.returncode and b"etcdserver: permission denied" in result.stderr,
          "missing etcd permission refusal")
    return "denied"


def rotate(pool, current, record):
    prefix = pool.prefix
    rbac = dict(
        broker_publish=deny(pool, "broker-east", "put", prefix + "release", "rejected"),
        cross_slot=deny(pool, "broker-east", "put", prefix + "held/west/test", "rejected"),
        cross_model=deny(pool, "operator-west", "get", prefix.rsplit("/",2)[0] + "/other/release"),
        operator_slot=deny(pool, "operator-east", "put", prefix + "held/east/test", "rejected"),
        broker_admin=deny(pool, "broker-west", "user", "list"),
    )
    pins = pool.pins
    old, new = pins["initial"], pins["next"]
    leaf = pool.pki / "gateway-east"
    accepted = pool.pki / "broker-east/accepted"
    selector = leaf / "current"
    tests = {}

    def verify(name, role, mode, expected):
        value = capture(*probe(pool, role, mode))
        check(value == expected, "identity check failed: " + name)
        tests[name] = value

    verify("before", "initial", "before", "200")
    for kind in ("expired", "foreign", "missing"):
        verify(kind, kind if kind != "missing" else "initial", kind, "tls_denied")
    verify("wrong_side", "west", "west", "403")
    verify("wrong_server", "initial", "hostname", "hostname")
    verify("not_active", "next", "new", "403")
    # Interrupted publication of a client generation must not downgrade to plaintext.
    replace(selector, new)
    record("east", "incomplete", "runtime_untrusted")
    record("west", "unaffected", "v2")
    replace(selector, old)
    record("east", "repaired", "v2")

    nonce = secrets.token_hex(32)
    check(pool.ticket("east", "claim", current, "a", nonce), "pre-rotation ticket")
    shutil.copytree(pool.pki / "next", leaf / new)
    replace(accepted, old + "\n" + new)
    verify("overlap_old", "initial", "overlap", "200")
    verify("overlap_new", "next", "overlap", "200")
    start = time.monotonic_ns()
    replace(selector, new)
    check(pool.ticket("east", "release", current, "a", nonce), "owner lost during rotation")
    record("east", "rotated", "v2")
    switch_ms = elapsed(start)
    # Reuse an already authenticated socket across the revocation boundary.
    with subprocess.Popen(probe(pool, "initial", "persist"), stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, text=True) as proc:
        try:
            check(select.select([proc.stdout], [], [], 15)[0] and
                  proc.stdout.readline().strip() == "ready", "no live session")
            start = time.monotonic_ns()
            replace(accepted, new)
            out, _ = proc.communicate("retired\n", timeout=10)
            check(proc.returncode == 0 and out.strip() == "403", "stale session admitted")
            tests["retired_session"] = out.strip()
            revoke_ms = elapsed(start)
        finally:
            if proc.poll() is None:
                proc.kill()
    # A process still configured with the retired generation must fail closed.
    replace(selector, old)
    record("east", "stale_client", "runtime_untrusted")
    replace(selector, new)
    shutil.rmtree(leaf / old)
    verify("retired", "initial", "old", "403")
    verify("active", "next", "final", "200")
    record("east", "retired", "v2")
    conn = http.client.HTTPConnection("127.0.0.1", pool.ports["gateway"], timeout=4)
    try:
        conn.request("GET", "/metrics")
        resp = conn.getresponse()
        count, = [int(line.split()[1]) for line in resp.read().decode().splitlines()
                  if line.startswith("securellm_control_connection_denials_total ")]
        check(resp.status == 200 and count >= 2, "missing identity telemetry")
    finally:
        conn.close()
    # Change the issuer and server leaf without bouncing the broker.
    previous, active = pins["server-east"], pins["server-replacement"]
    server = pool.pki / "broker-east"
    roots = leaf / "ca.crt"
    anchor = (pool.pki / "replacement.crt").read_text()
    old_anchor = roots.read_text()
    replace(roots, old_anchor + anchor)
    verify("original_server", "next", "fingerprint", previous)
    (pool.pki / "server-replacement").rename(server / active)
    start = time.monotonic_ns()
    replace(server / "current", active)
    verify("new_server", "next", "fingerprint", active)
    replace(roots, anchor)
    record("east", "new_anchor", "v2")
    server_ms = elapsed(start)
    # Isolate the negative test to an ephemeral client with just the retired CA.
    isolated_ca = pool.pki / "east.crt"
    command = isolated(pool, "next", "python", "-I", "-c", PROBE, "old_anchor", network="east",
                       extra=["-v", f"{isolated_ca}:/ca.crt:ro"])
    tests["old_anchor"] = capture(*command)
    check(tests["old_anchor"] == "unknown_issuer", "old root still verifies replacement")
    retired = subprocess.run(["openssl", "verify", "-CAfile", roots, "-purpose", "sslserver",
                              server / previous / "server.crt"], capture_output=True, timeout=5)
    check(retired.returncode != 0 and b"error 20 " in retired.stderr,
          "replacement bundle still trusts retired server")
    tests["retired_server"] = "unknown_issuer"
    shutil.rmtree(server / previous)
    check(pool.control("west", "current") == current, "model changed during rotation")
    return dict(schema=1, protocol="TLSv1.3", rbac=rbac, checks=tests,
                previous=old, active=new, revision=current, denials=count, switch_ms=switch_ms,
                revoke_ms=revoke_ms, server_ms=server_ms)
