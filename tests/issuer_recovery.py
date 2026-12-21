"""Local crash and rollback matrix. Uses real AES-GCM and fresh temporary keys."""
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integration/modelshield"))
from checkpoint import Journal, EMPTY, LIMIT, private
from issuer_ha import Controller, Unavailable
from workload import publish
from recovery_vault import RecoveryVault


class Recovery(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.j = Journal(self.root, "test", create=True)
        self.first = self.j.write({"seq": 1, "parent": EMPTY, "secret": "never-store-plaintext"})
        self.j.load(self.first, 11)
        self.next = self.j.write(dict(seq=2, parent=self.first))

    def test_recover_on_fresh_host(self):
        vault = RecoveryVault(self.root / "vault", "test", create=True)
        key = private(self.j.anchor / "wrapping.key")
        one = (1, self.first, 11)
        two = (2, self.next, 15)
        for row in (one, two, two):
            self.assertEqual(vault.archive(self.j, *row[1:], confirm=lambda *x: x == row), row[0])
        with self.assertRaises(ValueError):
            vault.archive(self.j, *one[1:], confirm=lambda *x: True)
        self.assertFalse(any(key in f.read_bytes() for f in vault.root.iterdir()))
        self.j.base.rename(self.root / "unavailable")
        self.j.anchor.rename(self.root / "offline")
        target = self.root / "replacement"
        fresh = RecoveryVault(vault.root, "test")
        self.assertEqual(fresh.restore(target, lambda *x: key, confirm=lambda *x: x == two), two)
        restored = Journal(target, "test")
        self.assertEqual(restored.load(self.next, 15)["seq"], 2)
        with self.assertRaises(ValueError):
            restored.load(self.first, 11)
        with self.assertRaises(ValueError):
            fresh.restore(target, lambda *x: key, confirm=lambda *x: True)

    def test_two_recovery_workers(self):
        vault = RecoveryVault(self.root / "vault", "test", create=True)
        vault.archive(self.j, self.first, 11, confirm=lambda *args: True)
        target = self.root / "replacement"
        key = private(self.j.anchor / "wrapping.key")
        children = []
        for _ in range(2):
            pid = os.fork()
            if pid == 0:
                try:
                    vault.restore(target, lambda *args: key, confirm=lambda *args: True)
                except ValueError as error:
                    os._exit(2 if str(error) == "target exists" else 3)
                os._exit(0)
            children.append(pid)
        statuses = [os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) for pid in children]
        self.assertEqual(sorted(statuses), [0, 2])
        self.assertEqual(Journal(target, "test").load(self.first, 11)["seq"], 1)

    def test_crash_or_authority_change_after_rename(self):
        vault = RecoveryVault(self.root / "vault", "test", create=True)
        key = private(self.j.anchor / "wrapping.key")
        vault.archive(self.j, self.first, 11, confirm=lambda *args: True)
        for crash in (False, True):
            target = self.root / ("crashed" if crash else "fenced")

            def fence(*args):
                if target.exists():
                    if crash:
                        os._exit(71)
                    return False
                return True

            pid = os.fork()
            if pid == 0:
                try:
                    vault.restore(target, lambda *args: key, confirm=fence)
                except ValueError as exc:
                    os._exit(72 if str(exc) == "lost recovery authority" else 73)
                os._exit(0)
            self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), 71 if crash else 72)
            self.assertTrue((target / ".restore-pending").is_file())
            with self.assertRaisesRegex(ValueError, "inactive recovery"):
                Journal(target, "test")

    def test_recovery_disagreement(self):
        vault = RecoveryVault(self.root / "vault", "test", create=True)
        target = self.root / "replacement"
        key = private(self.j.anchor / "wrapping.key")
        vault.archive(self.j, self.first, 11, confirm=lambda *x: True)
        stale = private(vault.head)
        vault.archive(self.j, self.next, 15, confirm=lambda *x: True)
        for answers, material in [([False], None), ([True, False], key), ([True], bytes(32))]:
            with self.assertRaises(ValueError):
                vault.restore(target, lambda *x: material, confirm=lambda *x: answers.pop(0))
            self.assertFalse(target.exists())
        publish(vault.head, stale)
        with self.assertRaises(ValueError):
            vault.restore(target, lambda *x: self.fail("key released"),
                          confirm=lambda *x: x == (2, self.next, 15))
        with self.assertRaises(ValueError):
            RecoveryVault(vault.root, "foreign").restore(target, lambda *x: key, confirm=lambda *x: True)
        publish(vault.root / self.first, b"damaged")
        with self.assertRaises(ValueError):
            vault.restore(target, lambda *x: self.fail("key released"), confirm=lambda *x: True)
        self.assertFalse(target.exists())

    def test_commit_ack_lost(self):
        j = Journal(self.root, "test")
        self.assertEqual(j.load(self.first, 11)["seq"], 1)
        self.assertEqual(j.load(self.next, 15), j.load(self.next, 15))
        for pointer in [(self.first, 11), (self.first, 15), (self.first, 17),
                        (self.next, 16), (self.next, True), ("../floor", 19)]:
            with self.assertRaises(ValueError):
                j.load(*pointer)

    def test_fork_gap(self):
        for seq, parent in [(3,self.first), (2,EMPTY), (True,self.first)]:
            orphan = self.j.write(dict(seq=seq, parent=parent))
            with self.assertRaisesRegex(ValueError, "fork"):
                self.j.load(orphan, 12)
        self.assertEqual(self.j.load(self.next, 13)["seq"], 2)

    def test_backup_then_both_lost(self):
        main, backup = (self.j.base / (self.next + "." + s) for s in ("primary", "backup"))
        main.write_bytes(b"damaged")
        self.j.load(self.next, 18)
        self.assertTrue(self.j.rescued)
        self.assertEqual(private(main), private(backup))
        main.unlink()
        backup.write_bytes(b"damaged")
        with self.assertRaisesRegex(ValueError, "no matching"):
            self.j.load(self.next, 18)

    def test_authentication(self):
        raw = private(self.j.base / (self.first + ".primary"))
        self.assertNotIn(b"never-store-plaintext", raw)
        for altered in [raw[:-1], bytes([raw[0]^1]) + raw[1:]]:
            with self.assertRaisesRegex(ValueError, "authentication"):
                self.j.open(b"state", altered)
        with self.assertRaises(ValueError):
            self.j.open(b"floor", raw)
        with self.assertRaises(ValueError):
            Journal(self.root, "other").load(self.first, 11)
        publish(self.j.anchor / "wrapping.key", os.urandom(32))
        with self.assertRaises(ValueError):
            Journal(self.root, "test").load(self.first, 11)

    def test_missing_witness(self):
        self.j.floor.unlink()
        with self.assertRaises(FileNotFoundError):
            self.j.load(self.next, 12)
        with self.assertRaises(FileExistsError):
            Journal(self.root, "test", create=True)
        (self.j.anchor / "wrapping.key").unlink()
        with self.assertRaises(FileNotFoundError):
            Journal(self.root, "test")

    def test_unsafe_files(self):
        link = self.root / "link"
        link.symlink_to(self.j.floor)
        with self.assertRaises(OSError):
            private(link)
        link.unlink()
        os.link(self.j.floor, link)
        with self.assertRaises(ValueError):
            private(self.j.floor)
        link.unlink()
        self.j.floor.chmod(0o644)
        with self.assertRaises(ValueError):
            private(self.j.floor)
        with self.assertRaises(ValueError):
            self.j.write({"seq": "a"*LIMIT})

    def test_unconfirmed_log_does_not_heal_or_advance(self):
        actor = Controller(dict(root=str(self.root), front="edge", prefix="/test/",
                                clients={"west":"client"}, cluster="123", epoch=7), "west")
        actor.term = 12
        original = private(self.j.floor)
        damaged = self.j.base / (self.next + ".primary")
        damaged.write_bytes(b"bad")
        def rejected(rules, puts):
            log = actor.base + "log/2"
            for rule in (("create", actor.leader, 12), ("value", actor.leader, "west"),
                         ("mod", actor.head, 15), ("value", actor.head, self.next),
                         ("mod", log, 15), ("value", log, self.next)):
                self.assertIn(rule, rules)
            return 0
        actor.txn = rejected
        with self.assertRaisesRegex(ValueError, "log mismatch"):
            self.j.load(self.next, 15, confirm=actor.confirm_log)
        self.assertEqual(private(self.j.floor), original)
        self.assertEqual(private(damaged), b"bad")
        self.assertFalse(self.j.rescued)
        actor.txn = lambda rules, puts: 16
        self.j.load(self.next, 15, confirm=actor.confirm_log)
        self.assertTrue(self.j.rescued)
        self.assertNotEqual(private(self.j.floor), original)

    def test_commit_not_confirmed(self):
        actor = Controller(dict(root=str(self.root), front="edge", prefix="/test/",
                                clients={"west":"client"}, cluster="123", epoch=7), "west")
        def unavailable(*args):
            raise Unavailable
        actor.txn = unavailable
        before = private(self.j.floor)
        with self.assertRaises(Unavailable):
            actor.commit(self.j, dict(seq=2, parent=self.first, stage="prepared"), 11)
        self.assertEqual(private(self.j.floor), before)
        self.j.prune(self.first)
        self.assertEqual(len(list(self.j.base.iterdir())), 2)


if __name__ == "__main__":
    unittest.main()
