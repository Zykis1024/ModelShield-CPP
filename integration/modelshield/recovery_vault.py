"""Cold recovery rehearsal with a separately provisioned witness and offline key."""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat

from checkpoint import EMPTY, Journal, private
from run import check
from workload import publish


def directory(path):
    info = path.lstat()
    check(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
          and info.st_mode & 0o077 == 0, "unsafe recovery root")


class RecoveryVault:
    """Trusted storage owner. Issuer hosts transfer ciphertext, never wrapping keys."""

    def __init__(self, root, scope, *, create=False):
        self.root = Path(root)
        self.scope = scope
        self.head = self.root / "head"
        if create:
            self.root.mkdir(mode=0o700)
            publish(self.head, json.dumps([scope, 0, EMPTY, 0]).encode())
        directory(self.root)

    @contextmanager
    def locked(self):
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            domain, seq, digest, mod = json.loads(private(self.head, 1024))
            check(domain == self.scope and type(seq) is int and type(mod) is int
                  and seq >= 0 and mod >= 0 and isinstance(digest, str)
                  and len(digest) == 64 and all(c in "0123456789abcdef" for c in digest),
                  "invalid witness")
            yield seq, digest, mod
        finally:
            os.close(fd)

    def archive(self, journal, digest, mod, *, confirm):
        check(callable(confirm), "missing quorum verifier")
        # Require the issuer's existing authenticated floor and external CAS proof.
        check(journal.domain == b"modelshield/identity/v1\0" + self.scope.encode("ascii") + b"\0",
              "wrong recovery scope")
        with self.locked() as (seq, last, revision):
            check((digest == last and mod == revision) or mod > revision, "witness rollback")
            state = journal.load(digest, mod, confirm=confirm)
            same = (state["seq"], digest, mod) == (seq, last, revision)
            check(same or (state["seq"] == seq + 1 and state["parent"] == last and mod > revision),
                  "witness fork")
            raw = private(journal.base / (digest + ".primary"))
            check(hashlib.sha256(raw).hexdigest() == digest, "checkpoint changed")
            publish(self.root / digest, raw)
            if not same:
                publish(self.head, json.dumps([self.scope, seq + 1, digest, mod]).encode())
            return state["seq"]

    def restore(self, destination, release_key, *, confirm):
        # Destination belongs to the replacement host, never an existing authority.
        target = Path(destination)
        with self.locked() as (seq, digest, mod):
            check(seq > 0 and digest != EMPTY and mod > 0, "uninitialized witness")
            raw = private(self.root / digest)
            check(hashlib.sha256(raw).hexdigest() == digest, "damaged recovery copy")
            check(confirm(seq, digest, mod), "unconfirmed recovery")
            check(not os.path.lexists(target), "target exists")
            key = release_key(self.scope, digest, mod)
            check(type(key) is bytes and len(key) == 32, "invalid recovery key")
            # Stage on the destination volume. Never expose a half-restored directory.
            import tempfile
            with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
                staging = Path(tmp)
                for name in ("witness", "checkpoints"):
                    (staging / name).mkdir(mode=0o700)
                publish(staging / "witness/wrapping.key", key)
                journal = Journal(staging, self.scope)
                state = journal.open(b"state", raw)
                check(type(state["seq"]) is int and state["seq"] == seq, "wrong sequence")
                journal.advance(seq, digest, mod)
                for suffix in (".primary", ".backup"):
                    publish(journal.base / (digest + suffix), raw)
                journal.load(digest, mod, confirm=confirm)
                check(not os.path.lexists(target), "target exists")
                # The marker moves with the directory. Even a fresh process cannot
                # open the journal after a crash between install and final fencing.
                publish(staging / ".restore-pending", digest.encode("ascii"))
                os.rename(staging, target)
                fd = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(fd)
                    check(confirm(seq, digest, mod), "lost recovery authority")
                    installed = os.open(target, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                    try:
                        os.unlink(".restore-pending", dir_fd=installed)
                        os.fsync(installed)
                    finally:
                        os.close(installed)
                finally:
                    os.close(fd)
            return seq, digest, mod
