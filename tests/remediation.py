"""Exercise transitions with real, digest-pinned history and synthetic candidate metadata."""

import copy
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import remediation as vex
import supply
from guard_contract import Failure, load
from inventory import library_owners


class Governance(unittest.TestCase):
    def setUp(self):
        self.review = load(vex.REVIEW)[0]
        self.date = datetime(2026, 12, 21, tzinfo=timezone.utc)
        self.before, _, revision = vex.baseline("amd64")
        self.bom = copy.deepcopy(self.before)
        component = self.bom["metadata"]["component"]
        self.decision = {"revision": revision, "architecture": "amd64", "run_attempt": "42:1",
                         "archive_sha256": component["hashes"][0]["content"]}
        for p in component["properties"]:
            if p["name"] == "modelshield:base":
                p["value"] = self.review["base"]
        sources = vex.source_packages(vex.components(self.bom))
        for name in ("zlib", "libzstd"):
            item = copy.deepcopy(sources["glibc"])
            item["name"] = name
            sources[name] = item
            self.bom["components"].append(item)
        for item in sources.values():
            name = vex.SUCCESSORS.get(item["name"], item["name"])
            version = self.review["versions"][name]
            purl = f"pkg:deb/debian/{name}@{quote(version)}?arch=source&distro=debian-13"
            item.update({"name": name, "version": version, "purl": purl, "bom-ref": purl})

    def evaluate(self, rows=None, when=None):
        findings = rows or []
        scan = {"scanned": self.date.isoformat(), "sbom_sha256": "1"*64, "findings": findings}
        reports, valid = vex.derive("amd64", self.bom, scan, self.decision,
                                    supply.blockers_for(findings, [], self.date),
                                    self.date, when or self.date)
        return reports, vex.outcome(supply.policy(findings, [], self.date), reports, valid)

    def test_history_and_rename(self):
        for arch in supply.ARCHES:
            bom, scan, _ = vex.baseline(arch)
            self.assertEqual(len(supply.blockers_for(scan["findings"], [], self.date)), 12)
            self.assertEqual(len(vex.components(bom)), 30)
        reports, result = self.evaluate()
        self.assertEqual(result["status"], "blocked")
        self.assertEqual((result["prior_fixed"], result["pending_advisories"]), (8, 4))
        changes = reports["remediation.json"]["changes"]
        self.assertEqual(sum("gcc-12@" in r["from"] and "gcc-14@" in r["to"] for r in changes), 2)
        for statement in reports["openvex.json"]["statements"]:
            self.assertEqual(statement["products"][0]["hashes"]["sha-256"],
                             self.decision["archive_sha256"])

    def test_conflicting_scan_and_new_blocker(self):
        url = vex.source_packages(vex.components(self.bom))["glibc"]["purl"]
        row = dict(id="CVE-2026-5450", purl=url, severity="Low", fix="unknown", exploited=False)
        reports, result = self.evaluate([row, row | {"id": "TEST-NEW", "exploited": True}])
        self.assertEqual(result["prior_fixed"], 7)
        self.assertEqual(result["pending_advisories"], 6)
        self.assertIn("TEST-NEW", reports["remediation.json"]["new_ids"])

    def test_expiry_and_drift(self):
        _, result = self.evaluate(when=self.date + timedelta(days=31))
        self.assertFalse(result["review_current"])
        vex.source_packages(vex.components(self.bom))["glibc"]["version"] = "later"
        _, result = self.evaluate()
        self.assertEqual(result["version_drift"], ["glibc"])
        self.assertEqual(result["prior_fixed"], 0)

    def test_reject_malformed_or_incomplete_review(self):
        old = vex.source_packages(vex.components(self.before))
        prior = supply.blockers_for(vex.baseline("amd64")[1]["findings"], [], self.date)
        for change in ({"successor": "openssl"}, {"tracker": ""}, {"review": "not_affected"}):
            review = copy.deepcopy(self.review)
            review["advisories"]["CVE-2026-5450"].update(change)
            with self.assertRaisesRegex(Failure, "review_scope"):
                vex.validate_review(review, prior, old)
        with self.assertRaisesRegex(Failure, "incomplete_review"):
            vex.validate_review(self.review | {"advisories": {}}, prior, old)

    def test_transitive_coverage(self):
        for arch, loader in (("arm64", "ld-linux-aarch64.so.1"), ("amd64", "ld-linux-x86-64.so.2")):
            libs = ["libc.so.6", "libm.so.6", loader, "libcrypto.so.3", "libssl.so.3", "libstdc++.so.6",
                    "libgcc_s.so.1", "libsodium.so.23", "libz.so.1", "libzstd.so.1"]
            runtime = [{"path": "lib/" + lib} for lib in libs]
            owners = library_owners(runtime, arch)
            self.assertEqual(owners["lib/libzstd.so.1"], "libzstd1")
            self.assertEqual(owners["lib/libz.so.1"], "zlib1g")
            self.assertEqual(len(set(owners.values())), 7)
            for bad in (runtime[:-1], runtime + [{"path": "lib/untracked.so"}],
                        runtime + runtime[:1]):
                with self.assertRaisesRegex(Failure, "runtime_package_coverage"):
                    library_owners(bad, arch)

    def test_vendor_disagreement(self):
        import vendor
        vendor.verify(self.review)
        with self.assertRaisesRegex(Failure, "vendor_digest"):
            vendor.verify(self.review | {"vendor_sha256": "f"*64})
        for name in vendor.TRACKED:
            review = copy.deepcopy(self.review)
            review["advisories"][name]["review"] = "fixed"
            with self.assertRaisesRegex(Failure, "vendor_disagreement"):
                vendor.verify(review)

    def test_package_table_scope(self):
        import vendor
        page = b"<h1>ID</h1><tr><td>gcc-14 (PTS)</td><td>sid</td><td>2</td><td>fixed</td></tr>"
        row = b"<tr><td></td><td>trixie</td><td>1</td><td>vulnerable</td></tr>"
        self.assertEqual(vendor.extract(page+row, "ID", "gcc-14", "1")["status"], "vulnerable")
        for data in (page, page+row+row, page+row.replace(b"trixie", b"sid"),
                     page+row.replace(b"vulnerable", b"unknown"), row):
            with self.assertRaises(Failure):
                vendor.extract(data, "ID", "gcc-14", "1")

    def test_identity(self):
        with patch.object(vex, "INDEX_SHA", "a"*64), self.assertRaisesRegex(Failure, "baseline_index"):
            self.evaluate()
        self.decision["archive_sha256"] = "0"*64
        with self.assertRaisesRegex(Failure, "product_identity"):
            self.evaluate()

    def test_clearance_requires_all_conditions(self):
        # Synthetic closed ledger only. Never substitute it for the shipping review.
        clean = {"remediation.json": {"changes": [], "pending": [], "drift": []}}
        for valid, raw, blocked in ((True, "eligible", False), (False, "eligible", True),
                                    (True, "blocked", True)):
            result = vex.outcome({"status": raw}, clean, valid)
            self.assertEqual(result["status"] == "blocked", blocked)


if __name__ == "__main__":
    unittest.main()
