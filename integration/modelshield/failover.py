"""Live crash injection for the host issuer. No test switches in the gateway or servers."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run import capture, check
import dataplane
from checkpoint import Journal
from identity import SIDES, deny, isolated
from issuer_ha import Controller, TTL, Unavailable
from rollout import SLOTS
from workload import Issuer, publish


def worker(path, role):
    spec = json.loads(path.read_text())
    side = "west" if role == "second" else "east"

    def event(key, value):
        publish(path.parent / (role + "." + key), str(value).encode())
        if key == "elected":
            publish(path.parent / (role + ".timestamp"), str(time.monotonic_ns()).encode())
        if role == "first" and key == "committed" and value == "prepared":
            os._exit(71)  # quorum accepted, no local acknowledgement
        if role == "second" and key == "selected" and value == "east":
            os._exit(72)  # only one gateway has switched

    actor = Controller(spec, side, event)
    if role == "first":
        with actor.locked():
            check(actor.campaign(actor.read(actor.head)[1]), "initial election")
        while not (path.parent / "second.waiting").exists():
            time.sleep(.1)
    while True:
        result = actor.step()
        if result == "standby":
            event("waiting", 1)
        if result == "current":
            break
        time.sleep(.5 if result == "standby" else 1)


def exercise(pool, epoch, record):
    clients, workers = {}, []
    path = pool.root / "issuers.json"

    def launch(role):
        proc = subprocess.Popen([sys.executable, "-I", __file__, path, role])
        workers.append(proc)
        return proc

    def read(name):
        return (pool.root / name).read_text("ascii")

    def wait_for(name, proc):
        limit = time.monotonic() + 45
        while not (pool.root / name).exists():
            check(proc.poll() is None and time.monotonic() < limit, "issuer stalled")
            time.sleep(.1)

    try:
        for side in SIDES:
            clients[side] = capture(*isolated(pool, "issuer-" + side, "python", "-I", "-c",
                                               "import time;time.sleep(600)", extra=["-d"]))
        spec = dict(root=str(pool.root), prefix=pool.prefix, cluster=pool.members["cluster"],
                    epoch=epoch, clients=clients, front=pool.front)
        publish(path, json.dumps(spec).encode())
        actor = Controller(spec, "east")
        checks = dict(broker=deny(pool, "broker-east", "put", actor.base + "test", "x"),
                      issuer=deny(pool, "issuer-west", "put", pool.prefix + "pending", "x"))
        initial = actor.bootstrap(pool.issuer, due=True)
        journal = Journal(pool.root, actor.scope)
        previous = pool.issuer.active
        capture("docker", "network", "disconnect", pool.quorum, clients["east"])
        try:
            try:
                actor.step()
            except Unavailable:
                checks["partition"] = "unavailable"
            else:
                raise ValueError("isolated issuer advanced")
            record("east", "issuer_partition", "v2")
        finally:
            capture("docker", "network", "connect", pool.quorum, clients["east"])
        check(actor.read(actor.head) == initial, "partition changed head")
        first = launch("first")
        wait_for("first.timestamp", first)
        second = launch("second")
        check(first.wait(timeout=40) == 71 and read("second.waiting") == "1", "election conflict")
        start = time.monotonic_ns()
        with actor.locked():
            prepared, mod = actor.read(actor.head)
            check(mod > initial[1], "missing intent")
            publish(journal.base / (prepared + ".primary"), b"damaged")
        record("west", "issuer_crash", "v2")
        check(second.wait(timeout=45) == 72 and read("second.repair") == prepared, "lost backup")
        crash = time.monotonic_ns()
        intent = journal.load(prepared, mod)
        candidate = intent["candidate"]
        for side, gen in zip(SIDES, (candidate, previous)):
            check((pool.issuer.edge(side) / "current").read_text() == gen[side][0], "split selector")
            record(side, "issuer_split", "v2")
        third = launch("third")
        wait_for("third.timestamp", third)
        check(third.wait(timeout=75) == 0, "issuer recovery failed")
        times = [(int(read(name + ".timestamp")) - t) // 1000000
                 for name, t in (("second", start), ("third", crash))]
        terms = [int(read(role + ".elected")) for role in ("first", "second", "third")]
        history = [actor.read(actor.base + "log/" + str(n)) for n in range(1, 6)]
        head = actor.read(actor.head)
        check(head == history[-1] and history[:2] == [initial, (prepared, mod)], "wrong history")
        actor.term = terms[-1]
        check(actor.guard(head[1]) and not actor.guard(mod), "expected revision fence")
        actor.term = terms[0]
        check(not actor.guard(head[1]), "stale leader")
        checks.update(term="denied", stale_head="denied")
        try:
            journal.load(*initial)
        except ValueError as exc:
            check(str(exc) == "identity revision rollback", "wrong replay failure")
            checks["rollback"] = "denied"
        else:
            raise ValueError("identity rollback accepted")
        final = journal.load(*head)
        check(final["stage"] == "stable" and final["active"] == candidate
              and read("second.replay") == read("third.replay") == candidate["east"][0]
              and len(list(journal.base.iterdir())) == 2, "divergent replay")
        issuer = Issuer.resume(pool, final)
        rows = issuer.confirm(candidate, issuer.revision, False)
        for side in SIDES:
            check(not (issuer.edge(side) / previous[side][0]).exists(), "retained leaf")
            record(side, "issuer_recovered", "v2")
        check(pool.control("east", "current") == epoch, "release changed")

        def pins(gen):
            return {**{k: gen[k]["pin"] for k in SLOTS}, **{s: gen[s][0] for s in SIDES}}

        return dict(schema=1, epoch=epoch, cluster=spec["cluster"], ttl=TTL, terms=terms,
                    history=[list(row) for row in history], takeover_ms=times, checks=checks,
                    repair=read("second.repair"), replay=read("third.replay"),
                    previous=pins(previous), active=pins(candidate),
                    revisions=[rows[k]["revision"] for k in SLOTS],
                    after={k: dataplane.remote(pool, k, "verify")["boot"] for k in SLOTS})
    finally:
        for proc in workers:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        for cid in clients.values():
            subprocess.run(["docker", "stop", "-t", "1", cid], timeout=15, stdout=subprocess.DEVNULL)


if __name__ == "__main__":
    worker(Path(sys.argv[1]), sys.argv[2])
