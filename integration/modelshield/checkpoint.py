"""Encrypted host checkpoints. Only a hash, not credential material, goes to etcd."""

import hashlib
import json
import os
import re
import stat
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from run import check
from workload import publish

EMPTY = "0" * 64
LIMIT = 128 * 1024


def private(path, limit=LIMIT):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        info = os.fstat(f.fileno())
        check(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
              and info.st_mode & 0o077 == 0 and info.st_nlink == 1
              and 0 < info.st_size <= limit, "unsafe identity checkpoint")
        raw = f.read(limit + 1)
        check(len(raw) == info.st_size, "checkpoint length")
        return raw


class Journal:
    """Crash order: ciphertext copies, quorum CAS, independent high-water mark."""

    def __init__(self, root, scope, *, create=False):
        check(not os.path.lexists(Path(root) / ".restore-pending"), "inactive recovery")
        self.base = Path(root) / "checkpoints"
        self.anchor = Path(root) / "witness"
        self.domain = b"modelshield/identity/v1\0" + scope.encode("ascii") + b"\0"
        self.rescued = False
        key = self.anchor / "wrapping.key"
        if create:
            # Never silently reseed a partially lost authority.
            self.anchor.mkdir(mode=0o700)
            self.base.mkdir(mode=0o700)
            publish(key, AESGCM.generate_key(bit_length=256))
        self.box = AESGCM(private(key, 32))
        self.floor = self.anchor / "floor"
        if create:
            self.advance(0, EMPTY, 0)

    def seal(self, kind, data):
        raw = json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
        check(len(raw) + 28 <= LIMIT, "oversized identity state")
        nonce = os.urandom(12)
        return nonce + self.box.encrypt(nonce, raw, self.domain + kind)

    def open(self, kind, raw):
        check(28 < len(raw) <= LIMIT, "encrypted checkpoint length")
        try:
            return json.loads(self.box.decrypt(raw[:12], raw[12:], self.domain + kind))
        except InvalidTag:
            raise ValueError("identity authentication failed") from None

    def advance(self, seq, digest, mod):
        publish(self.floor, self.seal(b"floor", [seq, digest, mod]))

    def write(self, state):
        raw = self.seal(b"state", state)
        digest = hashlib.sha256(raw).hexdigest()
        for suffix in (".primary", ".backup"):
            publish(self.base / (digest + suffix), raw)
        return digest

    def load(self, digest, mod, *, confirm=None):
        check(re.fullmatch("[a-f0-9]{64}", digest) and digest != EMPTY and
              type(mod) is int and mod > 0, "invalid identity head")
        seq, last, revision = self.open(b"floor", private(self.floor))
        same = digest == last and mod == revision
        check(same or mod > revision, "identity revision rollback")
        primary = self.base / (digest + ".primary")
        backup = self.base / (digest + ".backup")
        good = None
        damaged = []
        for path in (primary, backup):
            try:
                data = private(path)
                if hashlib.sha256(data).hexdigest() == digest:
                    good = data
                    continue
            except (OSError, ValueError):
                pass
            damaged.append(path)
        check(good is not None, "no matching identity backup")
        state = self.open(b"state", good)
        check(type(state["seq"]) is int and state["seq"] == seq + int(not same)
              and (same or state["parent"] == last), "identity checkpoint fork")
        # A locally authentic ciphertext is insufficient. Do not advance the
        # witness or heal either copy until the controller confirms the log.
        if confirm is not None:
            check(confirm(state["seq"], digest, mod), "identity log mismatch")
        # A commit may have succeeded even if its acknowledgement never arrived.
        if not same:
            self.advance(state["seq"], digest, mod)
        for path in damaged:
            self.rescued = True
            publish(path, good)
        return state

    def prune(self, keep):
        # Preserve only the two copies of the confirmed stable generation.
        for path in self.base.iterdir():
            if re.fullmatch(r"[a-f0-9]{64}\.(primary|backup)", path.name) and path.stem != keep:
                path.unlink()
