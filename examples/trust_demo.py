"""Exercise managed loading with disposable data. Use separate hosts for real keys."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


def demo(cli, root):
    def run(*args, reject=None):
        p = subprocess.run([cli, *args], text=True, capture_output=True, timeout=15)
        if reject:
            if (p.returncode, p.stdout, p.stderr.strip()) != (1, "", "modelshield: " + reject):
                raise RuntimeError("unexpected rejection result")
            print("REJECT ", reject)
            return None
        p.check_returncode()
        return p.stdout

    old, new, admin, store, data, scratch = [root / path for path in
                                           ("old", "new", "admin", "state", "data", "tmp")]
    scratch.mkdir(mode=0o700)
    for path in (old, new, admin):
        run("keygen", path)
    run("data-keygen", data)
    source = root / "sample"
    source.write_bytes(b"synthetic weights\n" * 4096)
    run("trust-init", store, "demo", "lab", old / "publisher.pub.pem", admin / "publisher.pub.pem", "1")

    def status():
        return json.loads(run("trust-status", store))

    def release(signer, n):
        package = root / str(n)
        run("pack-release", source, package, "demo", "v1", signer / "publisher.pem",
            data, "lab", str(n))
        return ["admit", package, signer / "publisher.pub.pem", data, scratch, "demo", "v1", store]

    first, second = release(old, 1), release(new, 2)
    key_id = json.loads(run(*first))["key_id"]
    print("ADMIT   sequence 1")
    run(*second, reject="key_unknown")
    run("trust-add", store, "lab", new / "publisher.pub.pem")
    run(*second)
    print("ROTATE  sequence 2, new signing key")
    run(*first, reject="rollback_denied")

    # A real operator independently verifies both digests before signing offline.
    target = hashlib.sha256((root / "1/manifest.json").read_bytes()).hexdigest()
    permit = root / "one-use.permit"
    permit.write_text(run("sign-recovery", admin / "publisher.pem",
                          status()["state_sha256"], target, "INC-42"))
    run(*first, permit)
    print("RECOVER sequence 1 once, highest stays at 2")
    run(*first, permit, reject="recovery_mismatch")
    run("trust-revoke", store, key_id)
    run(*first, reject="key_revoked")
    run(*second)
    state = status()
    if state["highest"] != 2 or state["recoveries"][0]["target"] != target or any(scratch.iterdir()):
        raise RuntimeError("unexpected final state")
    print("RESTART sequence 2, verified receipt INC-42")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        demo(args.cli.resolve(), Path(tmp))
