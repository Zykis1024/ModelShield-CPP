"""Cross-run triage controls. All advisory IDs and products here are synthetic."""

import copy
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import risk_review as review
from guard_contract import Failure


def write(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(obj).encode()
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


class Review(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        rev, archive, url = "a"*40, "b"*64, "pkg:generic/fixture@1"
        self.index = dict(schema=12, repository=review.supply.REPO, revision=rev, run_attempt="1:1",
                          review_sha256="c"*64, baseline_index_sha256="d"*64, policy_sha256="e"*64,
                          targets={}, status="blocked")
        now = "2026-12-15T04:00:00Z"
        for arch in review.supply.ARCHES:
            folder = self.root / arch
            files = {review.supply.archive_name(arch): archive}
            bom = files["bom.cdx.json"] = write(folder / "bom.cdx.json", dict(components=[dict(purl=url)]))
            product = {"@id": f"pkg:generic/modelshield-cpp@{rev}?arch={arch}",
                       "hashes": {"sha-256": archive}, "subcomponents": [{"@id": url}]}
            finding = dict(id="demo", severity="High", exploited=False, fix="unknown", purl=url)
            self.rows = {
                "risk.json": dict(scanned=now, database="fixture", findings=[finding], sbom_sha256=bom),
                "evidence/decision.json": dict(architecture=arch, revision=rev, archive_sha256=archive,
                                               decision="pass", run_attempt="1:1"),
                "remediation.json": dict(architecture=arch, pending=["demo"], drift=[], changes=[],
                                         expires="2026-12-29", review_active_at_scan=True, sbom_sha256=bom,
                                         review_sha256="c"*64, baseline_index_sha256="d"*64),
                "openvex.json": dict(timestamp=now, statements=[dict(vulnerability=dict(name="demo"),
                                           products=[product], status="under_investigation")]),
            }
            for name, row in self.rows.items():
                files[name] = write(folder / name, row)
            self.index["targets"][arch] = dict(files=files, policy=dict(
                pending_advisories=1, matches=1, prior_fixed=0, status="blocked", blocking=1, review_current=True))

    def snapshot(self, changed=None):
        if changed:
            self.index["targets"]["arm64"]["files"][changed] = write(self.root / "arm64" / changed,
                                                                      self.rows[changed])
        pin = write(self.root / "release-index.json", self.index)
        return review.snapshot(self.root, pin)

    def test_changes(self):
        old = self.snapshot()
        new = copy.deepcopy(old)
        new["run_attempt"] = "2:1"
        new["targets"]["arm64"]["pending"] = {"another": []}
        new["targets"]["amd64"]["pending"]["demo"][0]["match"]["fix"] = "fixed"
        changes = review.compare(old, new)["changes"]
        self.assertEqual(changes["arm64"]["absent_without_fix"], ["demo"])
        self.assertEqual(changes["arm64"]["reviewed_fixed"], [])
        self.assertEqual(changes["arm64"]["added"], ["another"])
        self.assertEqual(changes["amd64"]["changed_matches"], ["demo"])
        self.assertEqual(changes["amd64"]["persistent"], ["demo"])
        new["targets"]["arm64"]["fixed_at_scan"] = ["demo"]
        self.assertEqual(review.compare(old, new)["changes"]["arm64"]["reviewed_fixed"], ["demo"])
        with self.assertRaisesRegex(Failure, "same_run"):
            review.compare(old, old)
        new["targets"]["amd64"]["scan_time"] = "2000-01-01T00:00:00Z"
        with self.assertRaisesRegex(Failure, "time_order"):
            review.compare(old, new)

    def test_pins(self):
        self.snapshot()
        with self.assertRaisesRegex(Failure, "index_pin"):
            review.snapshot(self.root, "0"*64)
        write(self.root / "amd64/risk.json", {})
        with self.assertRaisesRegex(Failure, "report_pin"):
            self.snapshot()

    def test_product(self):
        self.rows["openvex.json"]["statements"][0]["products"][0]["hashes"]["sha-256"] = "0"*64
        with self.assertRaisesRegex(Failure, "vex_product"):
            self.snapshot("openvex.json")

    def test_contradiction(self):
        self.rows["openvex.json"]["statements"][0]["status"] = "fixed"
        with self.assertRaisesRegex(Failure, "contradicted_fix"):
            self.snapshot("openvex.json")

    def test_missing_arch(self):
        self.index["targets"].pop("arm64")
        with self.assertRaisesRegex(Failure, "unexpected_fields"):
            self.snapshot()

    def test_duplicate(self):
        self.rows["risk.json"]["findings"] *= 2
        with self.assertRaisesRegex(Failure, "ambiguous_match"):
            self.snapshot("risk.json")

    def test_aggregate(self):
        self.index["status"] = "eligible"
        with self.assertRaisesRegex(Failure, "aggregate"):
            self.snapshot()


if __name__ == "__main__":
    unittest.main()
