"""Offline handoff tests. Supply proof, restored dist and tarball for real refusal tests."""

from argparse import Namespace
from io import BytesIO
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import joint_gate as gate
import request_trace
from guard_contract import Failure, load
from release import digest


class Handoff(unittest.TestCase):
    def test_canonical_attempt(self):
        self.assertTrue(gate.run_attempt("251:2"))
        for item in (None, 12, True, "00:1", "1:01", "0:1", "1:0", "1٢:2", "1:1０", "1:1\n"):
            self.assertFalse(gate.run_attempt(item))

    def test_trace_projection(self):
        def uid(i):
            return f"12345678-1234-1234-1234-{i:012d}"

        rows = [dict(case="pair", via="gateway", status=200, request_id=uid(i),
                     ms=3, upstream_ms=2, occupied_ms=1) for i in range(15)]
        sample = dict(pairs=1, valid=dict(mock_control=uid(20), requests=rows,
                      disconnect=dict(request_id=uid(21))),
                      invalid=dict(mock_control=uid(22), requests=[]))
        report = request_trace.project(sample, "a" * 64)
        self.assertEqual(len(report), 18)
        self.assertNotIn(uid(1), str(report))
        self.assertFalse(set(report) & set(request_trace.project(sample, "b" * 64)))
        for override in ({"request_id": uid(1)}, {"request_id": "private"},
                         {"via": "direct"}, {"occupied_ms": -1}, {"ms": True}):
            with patch.dict(rows[0], override), self.assertRaises(Failure):
                request_trace.project(sample, "a" * 64)
        del rows[0]["upstream_ms"]
        with self.assertRaises(Failure):
            request_trace.project(sample, "a" * 64)

    def test_locks(self):
        config = gate.pin()
        for arch in config["archives"]:
            policy, lock = gate.configuration(replay_arch=arch)
            self.assertEqual(lock["binaryguard"]["version"], "0.5.0")
            self.assertIn(arch, policy["architectures"])
        with self.assertRaises(Failure):
            gate.configuration(replay_arch="other")

    def test_separate_tool_and_inference_policies(self):
        release = gate.pin()
        default = release["binaryguard_bundled_policy_sha256"]
        fixture = gate.ROOT / "tests/fixtures/binaryguard/phase10-policy.json"
        self.assertEqual(default, digest(fixture))
        arch = "arm64"
        _, lock = gate.configuration(replay_arch=arch)
        tool = lock["binaryguard"]
        current = lock["policy_sha256"]
        self.assertNotEqual(current, default)
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "tool"
            archive = Path(tmp) / "release.tar.gz"
            binary = Path(tmp) / "sample"
            binary.write_bytes(b"sample")
            tool["sha256"] = digest(binary)
            for policy in (current, "0"*64, default):
                metadata = dict(architecture=arch, system="linux", bytes=6, tool=tool,
                                revision=release["binaryguard_revision"], sha256=tool["sha256"],
                                policy_sha256=policy)
                prefix = "binaryguard-0.5.0-linux-arm64/"
                with tarfile.open(archive, "w:gz") as out:
                    out.add(binary, prefix + "bin/binaryguard")
                    data = json.dumps(metadata).encode()
                    member = tarfile.TarInfo(prefix + "build.json")
                    member.size = len(data)
                    out.addfile(member, BytesIO(data))
                release["archives"][arch] = digest(archive)
                with patch.object(gate, "tool_architecture", return_value=arch), \
                     patch.object(gate, "configuration", return_value=({}, lock)), \
                     patch.object(gate, "pin", return_value=release):
                    if policy == default:
                        gate.install(archive, dest)
                        self.assertEqual(dest.read_bytes(), binary.read_bytes())
                    else:
                        with self.assertRaisesRegex(Failure, "tool_metadata"):
                            gate.install(archive, dest)
                        self.assertFalse(dest.exists())

    def test_unsafe_members(self):
        for name, kind, repeat in (
            ("dist/../escape", tarfile.REGTYPE, False),
            ("/outside", tarfile.REGTYPE, False),
            ("dist/bin/elf", tarfile.SYMTYPE, False),
            ("dist/bin/elf", tarfile.LNKTYPE, False),
            ("dist/bin/elf", tarfile.FIFOTYPE, False),
            ("dist/bin/elf", tarfile.REGTYPE, True),
        ):
            with self.subTest(name=name, kind=kind), tempfile.TemporaryDirectory() as tmp:
                archive = Path(tmp) / "archive"
                with tarfile.open(archive, "w:gz") as out:
                    for _ in range(2 if repeat else 1):
                        item = tarfile.TarInfo(name)
                        item.type = kind
                        item.size = 1
                        out.addfile(item, BytesIO(b"x"))
                with self.assertRaises(Failure):
                    gate.unpack(archive, digest(archive), Path(tmp) / "restored")
                self.assertFalse((Path(tmp) / "escape").exists())

    def test_wrong_download(self):
        with tempfile.TemporaryDirectory() as tmp:
            wrong = Path(tmp) / "wrong"
            wrong.write_bytes(b"not an archive")
            dest = Path(tmp) / "out"
            with self.assertRaisesRegex(Failure, "archive_pin"):
                gate.install(wrong, dest)
            with self.assertRaisesRegex(Failure, "candidate_digest"):
                gate.unpack(wrong, "0"*64, dest)
            self.assertFalse(dest.exists())


def reject(fn, args, reason):
    try:
        fn(args)
    except Failure as error:
        if str(error) != reason:
            raise
    except subprocess.CalledProcessError:
        if reason != "bad_signature":
            raise
    else:
        raise AssertionError("accepted: " + reason)
    print("Correctly refused", reason)


def real(source, dist, archive):
    # Derive baseline values solely for mutations, after independent verification.
    data, _ = load(source / "decision.json")
    with tempfile.TemporaryDirectory() as tmp:
        files = Path(tmp) / "evidence"
        shutil.copytree(source, files)
        args = Namespace(
            evidence=files, dist=dist, archive=archive, revision=data["revision"],
            arch=data["architecture"], static_sha=data["static_receipt_sha256"],
            sha256=data["archive_sha256"], run=data["run_attempt"],
            observations_sha=data["observations_sha256"], gateway_image=data["gateway_image"],
            key_sha=digest(files / "public.pem"), command="verify",
        )
        gate.proof(args)
        for key, value, reason in (
            ("key_sha", "0"*64, "wrong_signer"),
            ("sha256", "0"*64, "candidate_digest"),
            ("static_sha", "0"*64, "static_receipt"),
            ("observations_sha", "0"*64, "live_identity"),
            ("gateway_image", "sha256:" + "0"*64, "live_identity"),
            ("run", args.run + "1", "decision_mismatch"),
        ):
            reject(gate.proof, Namespace(**(vars(args) | {key: value})), reason)
        # Recompute the observation digest after forging a successful downgrade.
        # Replay must reject the routing trace before comparing audit receipts.
        trace = files / "joint.json"
        original = trace.read_bytes()
        forged = json.loads(original)
        forged["rollout"]["requests"][7].update(http=200, slot="a", version="v1")
        trace.write_text(json.dumps(forged))
        reject(gate.statement, Namespace(**(vars(args) | {"observations_sha": digest(trace)})),
               "rollout_routes")
        for field, reason in (("expired", "consensus_fence"), ("one_held", "consensus_fence"),
                              ("no_majority", "consensus_routes")):
            forged = json.loads(original)
            if field == "no_majority":
                forged["consensus"]["requests"][8].update(http=200, result="v2")
            else:
                forged["consensus"]["decisions"][field] = True
            trace.write_text(json.dumps(forged))
            reject(gate.statement, Namespace(**(vars(args) | {"observations_sha": digest(trace)})), reason)
        for section, field, value, reason in (
            ("rbac", "broker_publish", "allowed", "identity_permissions"),
            ("checks", "retired_session", "200", "identity_checks"),
            ("checks", "old_anchor", "accepted", "identity_checks"),
        ):
            forged = json.loads(original)
            forged["consensus"]["identity"][section][field] = value
            trace.write_text(json.dumps(forged))
            reject(gate.statement, Namespace(**(vars(args) | {"observations_sha": digest(trace)})), reason)
        for field, value, reason in (("race", [200, 200], "channel_grants"),
                                     ("p95_us", {}, "channel_latency"),
                                     ("revision", 0, "channel_binding")):
            forged = json.loads(original)
            forged["consensus"]["data_plane"][field] = value
            trace.write_text(json.dumps(forged))
            reject(gate.statement, Namespace(**(vars(args) | {"observations_sha": digest(trace)})), reason)
        for field, value, reason in (("checks", {}, "workload_refusals"),
                                     ("after", dict.fromkeys("abc", "f"*64), "workload_continuity"),
                                     ("retired_ms", 1, "workload_time")):
            forged = json.loads(original)
            forged["consensus"]["workload"][field] = value
            trace.write_text(json.dumps(forged))
            reject(gate.statement, Namespace(**(vars(args) | {"observations_sha": digest(trace)})), reason)
        for field, value, reason in (("terms", [10,10,10], "issuer_order"),
                                     ("replay", "0"*64, "issuer_continuity"),
                                     ("checks", {}, "issuer_refusals"),
                                     ("history", [], "issuer_history")):
            forged = json.loads(original)
            forged["consensus"]["failover"][field] = value
            trace.write_text(json.dumps(forged))
            reject(gate.statement, Namespace(**(vars(args) | {"observations_sha": digest(trace)})), reason)
        trace.write_bytes(original)
        saved = files / "decision.json"
        raw = saved.read_bytes()
        saved.write_bytes(raw + b" ")
        reject(gate.proof, args, "bad_signature")
        saved.write_bytes(raw)
        final = files / "final"
        for filename in ("report.json", "receipt.json"):
            shutil.copyfile(files / "static" / filename, final / filename)
        reject(gate.statement, args, "audit_replay")
        receipt = final / "receipt.json"
        fake = json.loads(receipt.read_bytes())
        fake["mode"] = "candidate"
        receipt.write_text(json.dumps(fake))
        reject(gate.statement, args, "audit_identity")


if __name__ == "__main__":
    if len(sys.argv) == 4:
        real(*map(Path, sys.argv[1:]))
    else:
        unittest.main()
