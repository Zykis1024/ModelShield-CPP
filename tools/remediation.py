"""Replay an independently pinned baseline and issue product-scoped OpenVEX evidence."""

from datetime import date, timedelta, timezone

import vendor
from guard_contract import ROOT, fields, load, require

REVIEW = ROOT / "contracts/vex/review.json"
BASELINE = REVIEW.parent / "baseline"
INDEX_SHA = "bbb006faff3d419fc15d006cb97790ec999e507053d24abefc0b26416d14b74d"
OUTPUTS = {"openvex.json", "remediation.json", "reachability.json", "reproducibility.json", "isolation.json"}
TRACKER = "https://security-tracker.debian.org/tracker/"
PROJECT = "https://github.com/Zykis1024/ModelShield-CPP"
SUCCESSORS = {"glibc": "glibc", "openssl": "openssl", "gcc-12": "gcc-14"}


def baseline(arch):
    index, fingerprint = load(BASELINE / "release-index.json")
    require(fingerprint == INDEX_SHA, "baseline_index")
    files = index["targets"][arch]["files"]
    bom, inventory = load(BASELINE / arch / "bom.cdx.json")
    scan, risk = load(BASELINE / arch / "risk.json")
    require(inventory == files["bom.cdx.json"] == scan["sbom_sha256"]
            and risk == files["risk.json"], "baseline_digest")
    return bom, scan, index["revision"]


def components(bom):
    packages = {}
    for item in bom["components"]:
        if "purl" in item:
            url = item["purl"]
            require(url not in packages, "duplicate_package")
            packages[url] = item
    return packages


def source_packages(packages):
    result = {}
    for item in packages.values():
        if {"name": "modelshield:scope", "value": "debian-source"} in item["properties"]:
            require(item["name"] not in result, "ambiguous_source")
            result[item["name"]] = item
    return result


def differences(before, after):
    def files(bom):
        return {c["name"]: c["hashes"][0]["content"] for c in bom["components"]
                if c["type"] == "file"}

    old, new = components(before), components(after)
    left, right = files(before), files(after)
    return {
        "added": sorted(new.keys() - old.keys()),
        "removed": sorted(old.keys() - new.keys()),
        "metadata_changed": sorted(p for p in old.keys() & new.keys() if old[p] != new[p]),
        "files": [{"path": name, "before": left.get(name), "after": right.get(name)}
                  for name in sorted(left.keys() | right.keys()) if left.get(name) != right.get(name)],
    }


def validate_review(review, prior, old):
    fields(review, "schema reviewed expires vendor_sha256 base versions advisories".split())
    start, end = date.fromisoformat(review["reviewed"]), date.fromisoformat(review["expires"])
    require(review["schema"] == 1 and start < end <= start + timedelta(days=30), "review_window")
    records = review["advisories"]
    require(set(records) == {r["id"] for r in prior}, "incomplete_review")
    for row in prior:
        key = row["id"]
        item = records[key]
        fields(item, "source successor tracker review scope".split())
        source = item["source"]
        require(source in SUCCESSORS and row["purl"] == old[source]["purl"]
                and item["successor"] == SUCCESSORS[source]
                and item["tracker"] == TRACKER + key and len(item["scope"].strip()) >= 20
                and item["review"] in ("fixed", "under_investigation"), "review_scope")
    vendor.verify(review)
    return start, end


def derive(arch, bom, scan, decision, current_blockers, scanned, when):
    before, previous, revision = baseline(arch)
    review, review_sha = load(REVIEW)
    old = source_packages(components(before))
    current = source_packages(components(bom))
    prior = [r for r in previous["findings"]
             if r["exploited"] or r["severity"] in ("High", "Critical", "Unknown")]
    start, end = validate_review(review, prior, old)
    active = start <= scanned.astimezone(timezone.utc).date() < end
    component = bom["metadata"]["component"]
    properties = {p["name"]: p["value"] for p in component["properties"]}
    require(properties["modelshield:architecture"] == arch == decision["architecture"]
            and properties["modelshield:revision"] == decision["revision"]
            and component["hashes"][0]["content"] == decision["archive_sha256"], "product_identity")
    require(set(current) == set(review["versions"]), "source_inventory")
    drift = sorted(k for k, v in current.items() if v["version"] != review["versions"][k])
    if properties["modelshield:base"] != review["base"]:
        drift.append("base")

    # A missing scan match never closes an unresolved baseline item. A new
    # match at ANY severity contradicts a recorded fix for the same advisory.
    observed = {row["id"] for row in scan["findings"]}
    previous_ids = {row["id"] for row in previous["findings"]}
    by_id = {}
    for row in current_blockers:
        by_id.setdefault(row["id"], set()).add(row["purl"])
    tracked = review["advisories"]
    product_id = "pkg:generic/modelshield-cpp@" + decision["revision"] + "?arch=" + arch
    statements, changes, pending = [], [], []
    for key in sorted(tracked.keys() | by_id.keys()):
        record = tracked.get(key)
        packages = set(by_id.get(key, ()))
        status = "under_investigation"
        notes = "New blocking match. Review the affected dependency and upstream advisory."
        if record:
            source = record["successor"]
            package = current[source]["purl"]
            packages.add(package)
            if active and not drift and key not in observed and record["review"] == "fixed":
                status = "fixed"
            notes = record["scope"] + " " + record["tracker"]
            changes.append({"id": key, "from": old[record["source"]]["purl"], "to": package,
                            "observed": key in observed, "status": status})
        if status != "fixed":
            pending.append(key)
        product = {"@id": product_id, "hashes": {"sha-256": decision["archive_sha256"]},
                   "subcomponents": [{"@id": p} for p in sorted(packages)]}
        statements.append({"vulnerability": {"name": key}, "products": [product],
                           "status": status, "status_notes": notes})

    vex = {"@context": "https://openvex.dev/ns/v0.2.0",
           "@id": PROJECT + "/actions/runs/" + decision["run_attempt"].replace(":", "/attempts/")
                  + "#openvex-" + arch,
           "author": PROJECT + "/blob/" + decision["revision"] + "/tools/remediation.py",
           "timestamp": scan["scanned"], "version": 1, "statements": statements}
    review_valid = active and start <= when.astimezone(timezone.utc).date() < end
    summary = {"schema": 1, "baseline_index_sha256": INDEX_SHA, "baseline_revision": revision,
               "architecture": arch, "review_sha256": review_sha, "expires": review["expires"],
               "review_active_at_scan": active, "drift": drift, "changes": changes,
               "sbom": differences(before, bom), "new_ids": sorted(observed - previous_ids),
               "no_longer_observed": sorted(previous_ids - observed), "pending": pending,
               "sbom_sha256": scan["sbom_sha256"]}
    return {"openvex.json": vex, "remediation.json": summary}, review_valid


def outcome(raw, reports, valid):
    report = reports["remediation.json"]
    pending = len(report["pending"])
    fixed = sum(row["status"] == "fixed" for row in report["changes"])
    allowed = raw["status"] == "eligible" and valid and not pending and not report["drift"]
    return {**raw, "status": "eligible" if allowed else "blocked", "prior_fixed": fixed,
            "pending_advisories": pending, "version_drift": report["drift"],
            "review_current": valid}
