"""Deterministic fixture checks. Never run a tool or produce an audited release."""

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import guard_contract as contract
import release_gate as gate
from guard_contract import Failure, configuration, inventory, load, validate
from release import digest

FIX = ROOT / "tests/fixtures/binaryguard"
ARCHIVE = ROOT / "experiments/phase-10"
POLICY, LOCK = configuration()
MANIFEST, MANIFEST_SHA = load(FIX / "artifacts.json")
PROGRAMS = inventory(MANIFEST, POLICY)
ARGS = dict(
    mode="fixture",
    version="0.0.0-fixture",
    run_id="0" * 32,
    start=1700000000,
    end=1700000002,
    manifest_sha=MANIFEST_SHA,
    policy_sha=digest(FIX / "phase10-policy.json"),  # historical fixtures
    programs=PROGRAMS,
)


def sample(name="pass"):
    return load(FIX / (name + ".json"))[0]


def exercise():
    """Record only fixed simulation labels, never forward a fixture into audit mode."""
    outcomes = {}
    for name, code in (("pass", 0), ("reject", 1), ("error", 2)):
        result = validate(sample(name), code, **ARGS)
        outcomes[name] = {
            "exit": code,
            "decision": result,
            "sha256": digest(FIX / (name + ".json")),
        }
    for name, field, value in (
        ("digest", "sha256", "0" * 64),
        ("missing_rules", "rules", {}),
        ("missing_program", None, None),
        ("stale", "created_at", 1),
        ("replay", "run_id", "f" * 32),
        ("unknown_exit", None, None),
    ):
        data = sample()
        if name == "missing_program":
            data["artifacts"].pop()
        elif field:
            target = data if field in data else data["artifacts"][0]
            target[field] = value
        try:
            validate(data, 9 if name == "unknown_exit" else 0, **ARGS)
        except Failure as exc:
            outcomes[name] = {"exit": 2, "reason": str(exc)}
        else:
            raise AssertionError(name)
    return {
        "run_type": "fixture",
        "audited_release": False,
        "binaryguard": "pending",
        "manifest_sha256": MANIFEST_SHA,
        "policy_sha256": ARGS["policy_sha"],
        "cases": outcomes,
    }


class Contract(unittest.TestCase):
    def test_tool_host_is_independent_of_target(self):
        for cpu, path in (("aarch64", "lock.json"), ("x86_64", "lock.amd64.json")):
            with patch.object(contract.platform, "machine", return_value=cpu):
                _, lock = configuration()
                self.assertEqual(lock, load(contract.CONTRACT / path)[0])
                self.assertEqual(lock["binaryguard"]["version"], "0.5.0")
        with patch.object(contract.platform, "machine", return_value="unknown"):
            with self.assertRaisesRegex(Failure, "unsupported_tool_host"):
                configuration()

    def test_tls_is_inference_only(self):
        self.assertNotIn("libssl.so.3", POLICY["common"])
        self.assertNotIn("libssl.so.3", POLICY["programs"]["bin/modelshield-cli"]["additional"])
        self.assertIn("libssl.so.3", POLICY["programs"]["bin/modelshield-server"]["additional"])

    def test_archive(self):
        self.assertEqual(exercise(), load(ARCHIVE / "simulation.json")[0])

    def test_all_schema_examples(self):
        from jsonschema import Draft202012Validator

        for name in ("report", "manifest"):
            schema, _ = load(contract.CONTRACT / (name + ".schema.json"))
            Draft202012Validator.check_schema(schema)
        gate.schema_check("manifest", MANIFEST)
        for case in ("pass", "reject", "error"):
            gate.schema_check("report", sample(case))
            self.assertEqual(validate(sample(case), contract.CODES[case], **ARGS), case)
        with self.assertRaises(Failure):
            gate.schema_check("report", dict(sample(), extra=1))

    def test_report_identity(self):
        for key, value in (
            ("schema", True),
            ("schema", 2),
            ("run_type", "audit"),
            ("run_id", "1" * 32),
            ("created_at", 1700000003),
            ("created_at", True),
            ("created_at", 1699999999),
            ("policy_sha256", "1" * 64),
            ("manifest_sha256", "1" * 64),
            ("extra", False),
            ("tool", {}),
        ):
            with self.subTest(key=key), self.assertRaises(Failure):
                validate(dict(sample(), **{key: value}), 0, **ARGS)

    def test_no_fixture_promotion(self):
        args = dict(ARGS, mode="audit", version="1.0.0")
        for report in (sample(), dict(sample(), run_type="audit")):
            with self.assertRaises(Failure):
                validate(report, 0, **args)
        with self.assertRaisesRegex(Failure, "binaryguard_unpinned"):
            gate.invoke(None, None, FIX, PROGRAMS, {})

    def test_coverage_and_decisions(self):
        for key, value in (
            ("path", "../bin/tool"),
            ("path", "bin/modelshield-server"),
            ("build_id", "a" * 40),
            ("sha256", "f" * 64),
            ("rules", {}),
            ("other", 0),
            ("decision", "reject"),
        ):
            data = sample()
            data["artifacts"][0][key] = value
            with self.subTest(key=key), self.assertRaises(Failure):
                validate(data, 0, **ARGS)
        for rule, value in (("extra", "pass"), ("elf.pie", "skip"), ("elf.pie", "reject")):
            data = sample()
            data["artifacts"][0]["rules"][rule] = value
            with self.assertRaises(Failure):
                validate(data, 0, **ARGS)
        with self.assertRaisesRegex(Failure, "aggregate_decision"):
            validate(dict(sample("reject"), decision="pass"), 0, **ARGS)
        with self.assertRaisesRegex(Failure, "partial_error"):
            validate(dict(sample(), decision="error"), 2, **ARGS)

    def test_exit_matrix(self):
        for case, expected in contract.CODES.items():
            for code in (-9, 0, 1, 2, 3, 127, False):
                if type(code) is int and code == expected:
                    continue
                with self.subTest(code=code, case=case), self.assertRaises(Failure):
                    validate(sample(case), code, **ARGS)

    def test_parser(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp) / "report.json"
            with self.assertRaises(Failure):
                load(p)
            for raw in (
                b"",
                b"{",
                b"[]",
                b'{"a":{"v":0,"v":1}}',
                b'{"x":NaN}',
                b'{"x":1e999}',
                bytes([255]),
                b" " * (contract.LIMIT + 1),
            ):
                p.write_bytes(raw)
                with self.assertRaises(Failure):
                    load(p)
            link = Path(temp) / "alias"
            link.symlink_to(FIX / "pass.json")
            with self.assertRaises(Failure):
                load(link)

    def test_program_metadata(self):
        for key, value in (
            ("bytes", True),
            ("architecture", "amd64"),
            ("revision", "1" * 40),
            ("role", "inference"),
            ("needed", ["unknown.so"]),
            ("needed", []),
            ("needed", ["ld-linux-x86-64.so.2"]),
            ("path", "bin/modelshield-server"),
        ):
            data = copy.deepcopy(MANIFEST)
            data["artifacts"][0][key] = value
            with self.subTest(key=key), self.assertRaises(Failure):
                inventory(data, POLICY)

    def test_policy_and_executable_pins(self):
        with patch.object(contract, "POLICY", FIX / "pass.json"), self.assertRaises(Failure):
            configuration()
        with self.assertRaisesRegex(Failure, "tool_digest"):
            gate.invoke(FIX / "pass.json", {"sha256": "f" * 64}, FIX, PROGRAMS, {})

    def test_external_tool_boundary(self):
        # Even an exit-0 tool must supply its own fresh, correctly bound report.
        stub = FIX / "pass.json"
        pin = {"sha256": digest(stub), "version": "1.0.0"}
        receipt = {"manifest_sha256": MANIFEST_SHA, "policy_sha256": ARGS["policy_sha"]}

        def replay(cmd, **kwargs):
            self.assertTrue(Path(kwargs["cwd"]).is_dir())
            self.assertEqual(kwargs["timeout"], 120)
            Path(cmd[-1]).write_bytes(stub.read_bytes())
            return subprocess.CompletedProcess(cmd, 0)

        with (
            patch.object(gate.os, "access", return_value=True),
            patch.object(subprocess, "run", side_effect=replay),
            self.assertRaisesRegex(Failure, "wrong_run_type"),
        ):
            gate.invoke(stub, pin, FIX, PROGRAMS, receipt)
        with (
            patch.object(gate.os, "access", return_value=True),
            patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0)),
            self.assertRaises(Failure),
        ):
            gate.invoke(stub, pin, FIX, PROGRAMS, receipt)

    def test_joint_binding(self):
        record, _ = load(ARCHIVE / "arm64.json")
        params = ("version", "architecture", "revision", "config_digest")
        candidate = {key: record[key] for key in params}
        candidate["local_image_id"] = record["joint"]["modelshield_image"]
        joint = ARCHIVE / "joint.json"
        rev = record["joint"]["gateway_revision"]
        # Preserve the original artifact and refuse pre-isolation evidence at the current gate.
        archived, fingerprint = load(joint, 2 << 20)
        self.assertEqual(fingerprint, record["joint"]["observations_sha256"])
        self.assertEqual(archived["harness"]["run.py"], digest(ROOT / "experiments/phase-9/run.py.txt"))
        self.assertEqual(gate.analyze(archived), record["joint"]["summary"])
        with self.assertRaisesRegex(Failure, "harness_mismatch"):
            gate.joint_evidence(joint, rev, candidate, record)

        # Synthetic fixture for the current contract. Never change historical evidence.
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        joint = Path(work.name) / "fixture.json"
        archived["harness"]["run.py"] = digest(ROOT / "integration/modelshield/run.py")
        joint.write_text(json.dumps(archived))
        with self.assertRaisesRegex(Failure, "isolation_mismatch"):
            gate.joint_evidence(joint, rev, candidate, record)
        for case in ("valid", "invalid"):
            archived[case]["isolation"] = load(gate.runtime_policy.POLICY)[0]["events"]
        joint.write_text(json.dumps(archived))
        expected = record["joint"] | {"observations_sha256": digest(joint)}
        self.assertEqual(gate.joint_evidence(joint, rev, candidate, record), expected)
        for key in candidate:
            with self.subTest(key=key), self.assertRaises(Failure):
                gate.joint_evidence(joint, rev, dict(candidate, **{key: "other"}), record)
        with self.assertRaises(Failure):
            gate.joint_evidence(joint, "0" * 40, candidate, record)

    def test_archives_are_candidates(self):
        for arch in ("arm64", "amd64"):
            record, _ = load(ARCHIVE / (arch + ".json"))
            self.assertFalse(record["audited_release"])
            self.assertEqual(record["binaryguard"], "pending")
            self.assertIsNone(record["report_sha256"])
            self.assertEqual(record["policy_sha256"], ARGS["policy_sha"])
            self.assertEqual(record["architecture"], arch)
            self.assertEqual({row["path"] for row in record["readelf"]}, set(PROGRAMS))
            if arch == "arm64":
                self.assertEqual(record["manifest_sha256"], MANIFEST_SHA)


if __name__ == "__main__":
    if sys.argv[1:] == ["--replay"]:
        print(json.dumps(exercise(), indent=2))
    else:
        unittest.main()
