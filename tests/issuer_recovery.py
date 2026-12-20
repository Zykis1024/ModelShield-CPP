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


class Recovery(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.j = Journal(self.root, "test", create=True)
        self.first = self.j.write({"seq": 1, "parent": EMPTY, "secret": "never-store-plaintext"})
        self.j.load(self.first, 11)
        self.next = self.j.write(dict(seq=2, parent=self.first))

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
