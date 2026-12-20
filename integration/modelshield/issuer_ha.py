"""Single-host HA reconciler. Linearizable intent, then idempotent local effects."""
import base64
import fcntl
import json
import re
import shutil
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

from run import check
from identity import CTL, SIDES
from workload import Issuer
from checkpoint import EMPTY, Journal

TTL = 8


class Unavailable(Exception):
    pass


class Controller:
    def __init__(self, spec, side, hook=lambda *args: None, *, vault=None):
        self.root = Path(spec["root"])
        self.pool = SimpleNamespace(root=self.root, pki=self.root / "pki", front=spec["front"])
        self.side = side
        self.client = spec["clients"][side]
        self.cluster, self.epoch = spec["cluster"], spec["epoch"]
        prefix = spec["prefix"]
        check(side in SIDES and re.fullmatch(r"/[a-zA-Z0-9_./-]+/", prefix)
              and type(self.epoch) is int and self.epoch > 0, "invalid issuer deployment")
        self.scope = f"{self.cluster}:{prefix}:{self.epoch}"
        self.release = prefix + "release"
        self.base = prefix + "identity/"
        self.leader, self.head = self.base + "leader", self.base + "head"
        self.hook = hook
        self.vault = vault
        self.term = self.deadline = 0

    @contextmanager
    def locked(self):
        # A lease alone cannot serialize writes to ordinary files. Never transfer
        # local authority until the previous critical section has actually ended.
        with (self.root / "issuer.lock").open("ab") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield

    def rpc(self, *args, data=b""):
        try:
            r = subprocess.run(["docker", "exec", "-i", self.client, *CTL,
                                "--endpoints=https://kv1:2379,https://kv2:2379,https://kv3:2379",
                                "-w", "json", *args], input=data, capture_output=True, timeout=9)
        except subprocess.TimeoutExpired:
            raise Unavailable from None
        if r.returncode:
            raise Unavailable
        row = json.loads(r.stdout)
        check(str(row.get("header", row)["cluster_id"]) == self.cluster, "wrong identity cluster")
        return row

    def read(self, key):
        rows = self.rpc("get", key, "--consistency=l").get("kvs", [])
        if not rows:
            return EMPTY, 0
        kv, = rows
        return base64.b64decode(kv["value"], validate=True).decode("ascii"), int(kv["mod_revision"])

    def txn(self, compares, puts):
        rules = [("mod", self.release, self.epoch), *compares]
        lines = [f'{op}("{key}") = "{value}"' for op, key, value in rules]
        payload = "\n".join([*lines, "", *puts]) + "\n\n\n"
        row = self.rpc("txn", data=payload.encode("ascii"))
        return int(row["header"]["revision"]) if row.get("succeeded") is True else 0

    def authority(self, mod):
        return [("create", self.leader, self.term), ("value", self.leader, self.side),
                ("mod", self.head, mod)]

    def guard(self, mod):
        return self.txn(self.authority(mod), [f"put {self.base}fence {self.side}"])

    def confirm_log(self, seq, digest, mod):
        # Bind this log entry and head to the same transaction and leader term.
        # One compare failure (including expiry) must leave local storage alone.
        log = self.base + "log/" + str(seq)
        checks = [*self.authority(mod), ("value", self.head, digest),
                  ("mod", log, mod), ("value", log, digest)]
        return self.txn(checks, [f"put {self.base}fence {self.side}"])

    def campaign(self, mod):
        if not self.term and self.read(self.leader)[1]:
            return False
        lease = self.rpc("lease", "grant", str(TTL))
        check(int(lease["TTL"]) >= TTL and int(lease["ID"]), "invalid lease")
        rules = self.authority(mod) if self.term else [
            ("create", self.leader, 0), ("mod", self.head, mod)]
        # Reattach a fresh lease without changing the key's create_revision.
        rev = self.txn(rules, [f"put {self.leader} {self.side} --lease={int(lease['ID']):x}"])
        if not rev:
            self.term = self.deadline = 0
            return False
        if not self.term:
            self.term = rev
            self.hook("elected", rev)
        return True

    def commit(self, journal, state, mod):
        digest = journal.write(state)
        log = self.base + "log/" + str(state["seq"])
        rules = self.authority(mod) if mod else [("create", self.leader, 0), ("create", self.head, 0)]
        rev = self.txn([*rules, ("create", log, 0)],
                       [f"put {self.head} {digest}", f"put {log} {digest}"])
        check(rev, "issuer commit fenced")
        self.hook("committed", state["stage"])
        journal.advance(state["seq"], digest, rev)
        if state["stage"] == "stable":
            journal.prune(digest)
        return digest, rev

    def bootstrap(self, issuer, *, due=False):
        with self.locked():
            check(self.read(self.head)[1] == 0 and not issuer.pending and not issuer.retiring,
                  "issuer already initialized or busy")
            journal = Journal(self.root, self.scope, create=True)
            return self.commit(journal, dict(seq=1, parent=EMPTY, stage="stable",
                revision=issuer.revision, active=issuer.active, candidate=None,
                renew_at=0 if due else issuer.active["expires"] - issuer.renew_before,
                updates={k: v.decode("ascii") for k, v in issuer.updates.items()}), 0)

    def step(self):
        with self.locked():
            digest, mod = self.read(self.head)
            check(mod, "uninitialized identity")
            if not self.campaign(mod):
                return "standby"
            journal = Journal(self.root, self.scope)
            state = journal.load(digest, mod, confirm=self.confirm_log)
            # Do not advance or retire a generation before its encrypted
            # checkpoint reaches the optional independent recovery witness.
            if self.vault is not None:
                self.vault.archive(journal, digest, mod, confirm=self.confirm_log)
            if journal.rescued:
                self.hook("repair", digest)
            issuer = Issuer.resume(self.pool, state)
            old, new = state["active"], state["candidate"]
            stage = state["stage"]
            if stage == "stable":
                journal.prune(digest)
                if time.time() < state["renew_at"]:
                    return "current"
                state.update(stage="prepared", candidate=issuer.mint())
            elif stage == "prepared":
                check(new["expires"] > time.time() + issuer.grace, "candidate expired")
                self.hook("replay", new["east"][0])
                check(self.guard(mod), "replica fence")
                issuer.publish_replicas(new, old)
                check(self.guard(mod), "vault fence")
                issuer.rings(new, old)
                for side in SIDES:
                    check(self.guard(mod), "selector fence")
                    issuer.select_side(side, new)
                    self.hook("selected", side)
                self.deadline = time.monotonic() + issuer.grace
                state.update(stage="overlap", revision=issuer.revision + 1,
                             retire_at=time.time() + issuer.grace)
            elif stage == "overlap":
                if not self.deadline:
                    self.deadline = time.monotonic() + issuer.grace
                if time.time() < state["retire_at"] or time.monotonic() < self.deadline:
                    return "waiting"
                state.update(stage="retiring")
            else:
                check(stage == "retiring" and new["expires"] > time.time(), "unsafe retirement")
                check(self.guard(mod), "retire fence")
                issuer.rings(new)
                issuer.publish_replicas(new)
                check(self.guard(mod), "cleanup fence")
                for side in SIDES:
                    folder = issuer.edge(side) / old[side][0]
                    if folder.exists():
                        shutil.rmtree(folder)
                state.pop("retire_at")
                state.update(stage="stable", revision=issuer.revision + 1, active=new,
                             candidate=None, renew_at=new["expires"] - issuer.renew_before)
                self.deadline = 0
            state.update(parent=digest, seq=state["seq"] + 1)
            self.commit(journal, state, mod)
            return state["stage"]

    def run(self, stop):
        while not stop.is_set():
            try:
                self.step()
            except (Unavailable, OSError, subprocess.SubprocessError):
                self.term = self.deadline = 0
            stop.wait(1)
