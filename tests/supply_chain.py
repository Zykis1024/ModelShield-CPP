"""Policy tests and optional end-to-end controls against a real signed delivery."""

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import supply
from guard_contract import Failure, load
from verify_supply import MAIN


class Policy(unittest.TestCase):
    def setUp(self):
        self.now = datetime.now(timezone.utc)
        self.match = dict(id="test", purl="pkg:pypi/example@1", severity="High",
                          fix="not-fixed", exploited=False)
        self.exception = dict(id="test", purl=self.match["purl"], reviewer="ops",
                              reason="Tracked remediation due this week",
                              issued=self.now.isoformat(),
                              expires=(self.now + timedelta(days=7)).isoformat())

    def test_scope(self):
        for change, count in (({}, 0), ({"severity": "Critical"}, 1), ({"id": "other"}, 1),
                              ({"severity": "Unknown"}, 1), ({"purl": "pkg:pypi/example@2"}, 1),
                              ({"severity": "Low", "exploited": True}, 1)):
            result = supply.policy([self.match | change], [self.exception], self.now)
            self.assertEqual(result["blocking"], count)
        self.assertEqual(supply.policy([self.match], [], self.now)["status"], "blocked")

    def test_invalid_exceptions(self):
        for change in [{"expires": self.now.isoformat()}, {"purl": "pkg:pypi/example@*"},
                       {"expires": (self.now + timedelta(days=31)).isoformat()}, {"reason": ""}]:
            with self.assertRaises(Failure):
                supply.policy([], [self.exception | change], self.now)
        with self.assertRaises(Failure):
            supply.policy([], [self.exception] * 2, self.now)

    def test_inventory_and_freshness(self):
        with tempfile.TemporaryDirectory() as tmp:
            bom = Path(tmp) / "bom"
            bom.write_text('{"components":[]}')
            date = self.now - timedelta(days=7)
            scan = dict(grype=load(supply.POLICY)[0]["grype"], built=date.isoformat(),
                        scanned=date.isoformat(), sbom_sha256=supply.digest(bom),
                        database="https://grype.anchore.io/databases/x?checksum=sha256:" + "0"*64,
                        findings=[])
            decision = {"joint_invocation": {"end": 0}}
            self.assertEqual(supply.evaluate(scan, bom, decision)["status"], "eligible")
            with self.assertRaisesRegex(Failure, "database_expired"):
                supply.evaluate(scan, bom, decision, True)
            for change in ({"findings": [self.match]}, {"grype": "other"}, {"sbom_sha256": "0"*64}):
                with self.assertRaisesRegex(Failure, "scan_identity"):
                    supply.evaluate(scan | change, bom, decision)

    def test_scan_origin(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bom.json"
            path.write_text("{}")
            db = {"status": {"valid": True, "from": "snapshot", "built": "time"},
                  "providers": ["debian", "github", "kev"]}
            source = {"type": "sbom-file", "target": str(path)}
            descriptor = {"name": "grype", "version": load(supply.POLICY)[0]["grype"],
                          "db": db, "timestamp": "time"}
            report = {"matches": [], "descriptor": descriptor, "source": source,
                      "distro": {"name": "debian", "version": "13"}}
            self.assertEqual(supply.normalize(report, path)["sbom_sha256"], supply.digest(path))
            for change in ({"source": source | {"target": "other"}}, {"ignoredMatches": [1]},
                           {"descriptor": descriptor | {"db": db | {"providers": ["debian"]}}}):
                with self.assertRaisesRegex(Failure, "untrusted_scan"):
                    supply.normalize(report | change, path)

    def test_wrong_attempt(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "evidence").mkdir()
            supply.dump(folder / "evidence" / "decision.json",
                        {"revision": "0"*40, "run_attempt": "10:1", "architecture": "arm64"})
            for arch, revision, attempt in (("amd64", "0"*40, "10:1"),
                                            ("arm64", "1"*40, "10:1"),
                                            ("arm64", "0"*40, "10:2")):
                with self.assertRaisesRegex(Failure, "mixed_candidate"):
                    supply.replay(folder, arch, revision, attempt)

    def test_links_and_extras(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "a").write_text("a")
            with self.assertRaisesRegex(Failure, "unexpected_file_set"):
                supply.file_set(folder, set())
            (folder / "b").symlink_to("a")
            with self.assertRaisesRegex(Failure, "unexpected_link"):
                supply.file_set(folder, {"a", "b"})


def controls(directory, options):
    index = load(directory / "release-index.json")[0]
    allowed = index["status"] == "eligible" and index["ref"] == MAIN

    def check(path, args, expected=2):
        proc = subprocess.run([sys.executable, "-I", ROOT / "tools/verify_supply.py", path, *args],
                              check=False, capture_output=True, timeout=90)
        if proc.returncode != expected:
            raise AssertionError((proc.returncode, expected, proc.stderr[:160]))

    check(directory, options + ["--require-clean"], 0 if index["status"] == "eligible" else 1)
    check(directory, options + ["--require-release"], 0 if allowed else 1)
    for flag, value in (("--run", "1:1"), ("--revision", "0"*40), ("--ref", "refs/heads/other")):
        args = options.copy()
        args[args.index(flag) + 1] = value
        check(directory, args)
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / "delivery"
        shutil.copytree(directory, copy)
        for name in ("release-index.json", "amd64/bom.cdx.json", "arm64/risk.json",
                     "arm64/openvex.json", "amd64/remediation.json", "arm64/reachability.json",
                     "amd64/isolation.json", "arm64/isolation.json",
                     "amd64/evidence/joint.json", "arm64/evidence/joint.json",
                     "amd64/rebuild.json", "arm64/reproducibility.json",
                     "amd64/evidence/decision.sig", "arm64/modelshield-linux-arm64.tar.gz"):
            with (copy / name).open("ab") as stream:
                stream.write(b" ")
            check(copy, options)
            shutil.copyfile(directory / name, copy / name)
        bundle = copy / "provenance.json"
        data = json.loads(bundle.read_bytes())
        signature = data["dsseEnvelope"]["signatures"][0]
        sig = signature["sig"]
        signature["sig"] = ("A" if sig[0] != "A" else "B") + sig[1:]
        bundle.write_text(json.dumps(data))
        check(copy, options)
    print("Both gates and eighteen negative controls passed")


if __name__ == "__main__":
    if len(sys.argv) > 1:
        controls(Path(sys.argv[1]), sys.argv[2:])
    else:
        unittest.main()
