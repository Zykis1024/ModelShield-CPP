"""Separate source, archive and replacement processes. Synthetic, ephemeral data only."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def worker(role, root):
    sys.path.insert(0, str(ROOT / "integration/modelshield"))
    from checkpoint import EMPTY, Journal, private
    from recovery_vault import RecoveryVault
    from run import check
    from workload import publish

    if role == "origin":
        journal = Journal(root, "lab", create=True)
        digest = journal.write(dict(seq=1, parent=EMPTY, payload="new host"))
        journal.load(digest, 17)
        vault = RecoveryVault(root / "archive", "lab", create=True)
        vault.archive(journal, digest, 17, confirm=lambda *x: x == (1, digest, 17))
        return dict(key=private(journal.anchor / "wrapping.key").hex(),
                    blob=private(vault.root / digest).hex(), digest=digest,
                    head=private(vault.head).hex())

    bundle = json.load(sys.stdin)
    scope = (1, bundle["digest"], 17)
    vault = RecoveryVault(root / "archive", "lab", create=True)
    publish(vault.head, bytes.fromhex(bundle["head"]))
    publish(vault.root / scope[1], bytes.fromhex(bundle["blob"]))
    if role == "witness":
        check(set(bundle) == {"digest", "head", "blob"}, "unexpected witness input")
        with vault.locked() as witnessed:
            check(witnessed == scope, "wrong witness")
        return dict(digest=scope[1], head=private(vault.head).hex(),
                    blob=private(vault.root / scope[1]).hex())

    target = root / "fresh"
    def confirm(*row):
        return row == scope and (role == "replace" or not target.exists())

    try:
        vault.restore(target, lambda *args: bytes.fromhex(bundle["key"]), confirm=confirm)
    except ValueError as error:
        check(role == "elect" and str(error) == "lost recovery authority", "wrong fence")
        try:
            Journal(target, "lab")
        except ValueError as inactive:
            check(str(inactive) == "inactive recovery", "wrong failure")
            return "inactive"
        raise RuntimeError("inactive journal opened")
    check(role == "replace", "lost fencing")
    return Journal(target, "lab").load(scope[1], 17, confirm=confirm)["payload"]


def rehearse(image):
    prefix = [sys.executable, "-I", __file__]
    if image:
        prefix = ["docker", "run", "--rm", "-i", "--network", "none", "--read-only",
                  "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                  "--user", "10001:10001", "--tmpfs", "/tmp:rw,nosuid,nodev,size=16m"]
        for name in ("tests", "integration", "tools"):
            prefix.extend(["--mount", f"type=bind,src={ROOT / name},dst=/lab/{name},readonly"])
        prefix.extend(["--entrypoint", "python3", image, "-I", "/lab/tests/replacement_nodes.py"])

    def transfer(role, content):
        proc = subprocess.run([*prefix, role], input=json.dumps(content).encode(),
                              stdout=subprocess.PIPE, timeout=60, check=True)
        return json.loads(proc.stdout)

    # Trusted harness represents the separate, offline key custodian and transfer channel.
    origin = transfer("origin", {})
    key = origin.pop("key")
    archive = transfer("witness", origin)
    if archive != origin:
        raise RuntimeError("archive disagreement")
    for role, expected in (("elect", "inactive"), ("replace", "new host")):
        if transfer(role, dict(archive, key=key)) != expected:
            raise RuntimeError("restore disagreement")
    print("isolated handoff, late election and cold recovery passed")


if __name__ == "__main__":
    if len(sys.argv) == 1 or sys.argv[1] == "--image":
        rehearse(sys.argv[2] if len(sys.argv) > 1 else None)
    elif sys.argv[1] in {"origin", "witness", "elect", "replace"}:
        with tempfile.TemporaryDirectory() as tmp:
            print(json.dumps(worker(sys.argv[1], Path(tmp))))
    else:
        raise SystemExit(2)
