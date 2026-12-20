"""Fresh processes, real signatures, disposable state. No downloads."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import resource
import signal
import subprocess
import sys
import tempfile
import unittest

CLI, OPENSSL, SCENARIO, *PROBE = sys.argv[1:]


def run(*args):
    return subprocess.run([CLI, *args], text=True, capture_output=True, timeout=30)


class Trust(unittest.TestCase):
    def call(self, *args):
        p = run(*args)
        self.assertEqual((p.returncode, p.stderr), (0, ""))
        return json.loads(p.stdout)

    def refuse(self, code, *args):
        p = run(*args)
        self.assertEqual((p.returncode, p.stdout, p.stderr.strip()), (1, "", "modelshield: " + code))

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.store = self.root / "state"
        self.snapshot = self.store / "trust.state"
        self.scratch = self.root / "scratch"
        self.scratch.mkdir(mode=0o700)
        self.input = self.root / "in"
        self.input.write_bytes(b"x" * 131075)
        self.data = self.root / "data"
        self.call("data-keygen", self.data)
        for name in ("a", "b", "admin"):
            self.call("keygen", self.root / name)
        self.init = ("trust-init", self.store, "demo", "lab", self.pub(), self.pub("admin"), "2")
        self.call(*self.init)
        self.old = self.pack("old", 2)
        self.new = self.pack("new", 7)

    def tearDown(self):
        self.assertFalse(list(self.scratch.iterdir()))

    def pub(self, signer="a"):
        return self.root / signer / "publisher.pub.pem"

    def pack(self, name, sequence, signer="a", publisher="lab"):
        package = self.root / name
        # Same model_version for every release, so the version pin cannot mask replay.
        self.call("pack-release", self.input, package, "demo", "v1",
                  self.root / signer / "publisher.pem", self.data, publisher, str(sequence))
        return package

    def args(self, package, signer="a", permit=None):
        return ["admit", package, self.pub(signer), self.data, self.scratch, "demo", "v1",
                self.store, *([permit] if permit else [])]

    def test_promotion(self):
        self.call(*self.args(self.old))
        first = self.status()
        pin = hashlib.sha256((self.new / "manifest.json").read_bytes()).hexdigest()
        promote = ["promote", *self.args(self.new)[1:], first["state_sha256"], pin]
        self.refuse("candidate_changed", *promote[:-1], "0" * 64)
        self.call("trust-cancel", self.store)
        self.refuse("stale_promotion", *promote)
        promote[-2] = self.status()["state_sha256"]
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: run(*promote), range(2)))
        self.assertEqual(sorted(p.returncode for p in results), [0, 1])
        self.assertIn("stale_promotion", next(p.stderr for p in results if p.returncode))
        accepted = self.status()
        self.assertEqual(accepted["manifest_sha256"], pin)
        self.refuse("promotion_not_newer", *promote[:-2], accepted["state_sha256"], pin)
        self.refuse("rollback_denied", *self.args(self.old))
        self.assertEqual(accepted, self.status())

    def status(self):
        return self.call("trust-status", self.store)

    def permit(self, package, signer="admin"):
        digest = hashlib.sha256((package / "manifest.json").read_bytes()).hexdigest()
        p = run("sign-recovery", self.root / signer / "publisher.pem",
                self.status()["state_sha256"], digest, "INC-42")
        self.assertEqual(p.returncode, 0)
        grant = self.root / ("permit-" + signer)
        grant.write_text(p.stdout)
        return grant

    def test_rotation(self):
        self.refuse("trust_create_failed", *self.init)
        self.refuse("key_role_conflict", "trust-add", self.store, "lab", self.pub("admin"))
        self.refuse("publisher_mismatch", *self.args(self.pack("liar", 3, publisher="other")))
        self.refuse("below_minimum", *self.args(self.pack("too-old", 1)))
        b = self.pack("rotated", 6, "b")
        self.refuse("key_unknown", *self.args(b, "b"))
        self.call("trust-add", self.store, "lab", self.pub("b"))
        first = self.call(*self.args(self.old))
        self.assertEqual(first["key_id"], json.loads((self.new / "manifest.json").read_bytes())["key_id"])
        self.call(*self.args(b, "b"))
        self.refuse("rollback_denied", *self.args(self.old))
        self.call("trust-revoke", self.store, first["key_id"])
        self.refuse("key_revoked", *self.args(self.new))
        self.refuse("key_revoked", *self.args(self.old, permit=self.permit(self.old)))
        self.refuse("key_exists", "trust-add", self.store, "alias", self.pub())
        self.call(*self.args(b, "b"))
        self.assertEqual(self.status()["highest"], 6)

    def test_binding(self):
        legacy = self.root / "v1"
        self.call("pack-sealed", self.input, legacy, "demo", "v1",
                  self.root / "a/publisher.pem", self.data)
        self.refuse("publication_required", *self.args(legacy))
        self.call(*self.args(self.old))
        prior = self.snapshot.read_bytes()
        manifest = self.new / "manifest.json"
        original = json.loads(manifest.read_bytes())
        self.assertEqual(original["version"], 2)
        def replace(**fields):
            manifest.write_text(json.dumps(dict(original, **fields), separators=(",", ":")) + "\n")

        def resign():
            subprocess.run([OPENSSL, "pkeyutl", "-sign", "-rawin", "-inkey",
                            self.root / "a/publisher.pem", "-in", manifest,
                            "-out", self.new / "manifest.sig"], check=True)

        replace(sequence=8)
        self.refuse("signature_invalid", *self.args(self.new))
        resign()
        self.refuse("authentication_failed", *self.args(self.new))
        replace(key_id="0" * 64)
        resign()
        self.refuse("key_id_mismatch", *self.args(self.new))
        replace(sequence=0)
        resign()
        self.refuse("invalid_publication", *self.args(self.new))
        damaged = self.pack("damaged", 100)
        payload = damaged / "weights.bin"
        data = payload.read_bytes()
        payload.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        self.refuse("authentication_failed", *self.args(damaged))
        self.assertEqual(prior, self.snapshot.read_bytes())

    def test_recovery(self):
        self.call(*self.args(self.new))
        before = self.status()
        self.call(*self.args(self.new))
        self.assertEqual(before, self.status())
        self.refuse("sequence_conflict", *self.args(self.pack("duplicate", 7)))
        self.refuse("signature_invalid", *self.args(self.old, permit=self.permit(self.old, "a")))
        permit = self.permit(self.old)
        self.refuse("recovery_mismatch", *self.args(self.pack("other", 2), permit=permit))
        self.assertEqual(before, self.status())
        self.call("trust-cancel", self.store)
        self.refuse("recovery_mismatch", *self.args(self.old, permit=permit))
        permit = self.permit(self.old)
        self.call(*self.args(self.old, permit=permit))
        self.refuse("recovery_mismatch", *self.args(self.old, permit=permit))
        self.refuse("rollback_denied", *self.args(self.old))
        after = self.status()
        self.assertEqual(after["recoveries"], [{
            "revision": after["revision"], "ticket": "INC-42", "source": before["manifest_sha256"],
            "target": hashlib.sha256((self.old / "manifest.json").read_bytes()).hexdigest()}])
        self.assertEqual(after["highest"], 7)
        self.assertEqual(after["manifest_sha256"], before["manifest_sha256"])

    def test_scope(self):
        self.call(*self.args(self.new))
        permit = self.permit(self.old)
        other = self.root / "other"
        self.call("trust-init", other, *self.init[2:])
        self.call(*self.args(self.new)[:-1], other)
        self.refuse("recovery_mismatch", *self.args(self.old)[:-1], other, permit)
        self.call("trust-add", self.store, "lab", self.pub("b"))
        self.refuse("recovery_mismatch", *self.args(self.old, permit=permit))
        self.refuse("recovery_not_needed", *self.args(self.new, permit=permit))
        self.assertEqual(self.status()["recoveries"], [])

    def test_concurrent(self):
        releases = [self.pack("rel" + str(i), i) for i in (4, 8, 3, 11, 6, 9)]
        with ThreadPoolExecutor(6) as pool:
            rows = list(pool.map(lambda pkg: run(*self.args(pkg)), releases))
            for row in rows:
                self.assertIn((row.returncode, row.stderr.strip()),
                              [(0, ""), (1, "modelshield: rollback_denied")])
            self.assertEqual(self.status()["highest"], 11)
            args = self.args(self.old, permit=self.permit(self.old))
            attempts = list(pool.map(lambda _: run(*args), range(6)))
            self.assertEqual(sorted(p.returncode for p in attempts), [0, 1, 1, 1, 1, 1])
            self.assertEqual({p.stderr.strip() for p in attempts if p.returncode},
                             {"modelshield: recovery_mismatch"})
            self.assertEqual(self.status()["highest"], 11)

    def test_interrupted(self):
        # Fail the state write after decryption. The 1-byte scratch fits the
        # limit, the new snapshot cannot. Restart from the original generation.
        self.call(*self.args(self.old))
        before = self.snapshot.read_bytes()
        self.input.write_bytes(b"x")
        candidate = self.pack("next", 8)

        def cap():
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (64, 64))

        p = subprocess.run([CLI, *self.args(candidate)], preexec_fn=cap,
                           text=True, capture_output=True, timeout=15)
        self.assertEqual((p.returncode, p.stderr.strip()), (1, "modelshield: trust_write_failed"))
        self.assertEqual(self.snapshot.read_bytes(), before)
        self.assertEqual(self.status()["highest"], 2)
        self.call(*self.args(candidate))
        self.assertEqual(self.status()["highest"], 8)

    def test_storage(self):
        self.call(*self.args(self.old))
        pending = self.store / ".trust.pending"
        pending.write_bytes(b"interrupted write")
        self.assertEqual(self.status()["highest"], 2)
        self.call(*self.args(self.new))
        self.assertFalse(pending.exists())
        self.store.chmod(0o755)
        self.refuse("trust_store_unavailable", *self.args(self.new))
        self.store.chmod(0o700)
        self.snapshot.chmod(0o644)
        self.refuse("trust_state_invalid", *self.args(self.new))
        self.snapshot.chmod(0o600)
        data = self.snapshot.read_bytes()
        self.snapshot.write_bytes(data[:-4] + b"xx\n")
        self.refuse("trust_state_invalid", *self.args(self.old))
        self.snapshot.unlink()
        self.refuse("trust_state_invalid", *self.args(self.old))
        self.snapshot.symlink_to(self.input)
        self.refuse("trust_state_invalid", *self.args(self.old))

    def test_engine(self):
        def reject(code, package, signer="a", store=True, permit=None):
            p = subprocess.run([PROBE[0], "reject", package, self.pub(signer), self.data,
                                self.scratch, *([self.store] if store else []),
                                *([permit] if permit else [])],
                               capture_output=True, text=True, timeout=30)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual([s.split()[:3] for s in p.stdout.splitlines()], [[code, "0", "0"]] * 3)

        reject("trust_required", self.old, store=False)
        reject("key_unknown", self.pack("unknown", 8, "b"), "b")
        current = self.call(*self.args(self.new))
        reject("rollback_denied", self.old)
        reject("sequence_conflict", self.pack("conflict", 7))
        reject("signature_invalid", self.old, permit=self.permit(self.old, "a"))
        self.call("trust-revoke", self.store, current["key_id"])
        reject("key_revoked", self.new)
        self.snapshot.write_bytes(b"broken")
        reject("trust_state_invalid", self.new)


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0], "Trust.test_" + SCENARIO])
