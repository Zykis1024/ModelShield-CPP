"""Assemble two verified candidates, scan their inventories, and enforce release policy."""

import json
import re
import subprocess
import sys
import tempfile
from argparse import Namespace
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import reachability
import remediation
import reproducible
import runtime_policy
from guard_contract import fields, hex_id, load, require
from inventory import POLICY, bom
from joint_gate import proof, unpack
from release import digest

REPO = "Zykis1024/ModelShield-CPP"
ARCHES = ("amd64", "arm64")
EVIDENCE = {"decision.json", "decision.sig", "public.pem", "joint.json",
            "static/report.json", "static/receipt.json", "final/report.json", "final/receipt.json"}
MAX_AGE = timedelta(days=5)
LEVELS = {"Unknown", "Negligible", "Low", "Medium", "High", "Critical"}


def dump(dest, value):
    with dest.open("x") as out:
        print(json.dumps(value, sort_keys=True, indent=2, allow_nan=False), file=out)


def timestamp(value):
    date = datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(date.tzinfo is not None, "timestamp_zone")
    return date


def blockers_for(findings, exceptions, when):
    require(isinstance(findings, list) and isinstance(exceptions, list), "invalid_policy")
    approved = set()
    for item in exceptions:
        fields(item, "id purl reason reviewer issued expires".split())
        start, end = timestamp(item["issued"]), timestamp(item["expires"])
        require(start <= when < end <= start + timedelta(days=30)
                and re.fullmatch(r"[A-Za-z0-9_.-]+", item["reviewer"])
                and len(item["reason"].strip()) >= 12, "invalid_or_expired_exception")
        key = item["id"], item["purl"]
        require(key not in approved and "*" not in "".join(key)
                and key[1].startswith("pkg:") and "@" in key[1], "exception_scope")
        approved.add(key)
    blockers = []
    for row in findings:
        fields(row, "id purl severity fix exploited".split())
        require(row["severity"] in LEVELS and type(row["exploited"]) is bool
                and all(isinstance(row[k], str) and row[k].strip()
                        for k in ("id", "purl", "fix")), "invalid_finding")
        if row["exploited"] or row["severity"] in ("Critical", "Unknown") or (
            row["severity"] == "High" and (row["id"], row["purl"]) not in approved
        ):
            blockers.append(row)
    return blockers


def policy(findings, exceptions, when):
    blockers = blockers_for(findings, exceptions, when)
    return {"status": "blocked" if blockers else "eligible",
            "matches": len(findings), "blocking": len(blockers)}


def normalize(report, sbom):
    desc = report["descriptor"]
    config = load(POLICY)[0]
    db = desc["db"]["status"]
    require(desc["name"] == "grype" and desc["version"] == config["grype"]
            and db["valid"] is True and {"debian", "github", "kev"} <= set(desc["db"]["providers"])
            and report["distro"]["name"] == "debian" and report["distro"]["version"] == "13"
            and report["source"] == {"type": "sbom-file", "target": str(sbom)}
            and not report.get("ignoredMatches") and isinstance(report["matches"], list),
            "untrusted_scan")
    findings = []
    for match in report["matches"]:
        v = match["vulnerability"]
        findings.append(dict(id=v["id"], severity=v["severity"], fix=v["fix"]["state"],
                             exploited=bool(v.get("knownExploited")), purl=match["artifact"]["purl"]))
    return {"grype": desc["version"], "built": db["built"], "scanned": desc["timestamp"],
            "database": db["from"], "sbom_sha256": digest(sbom), "findings": findings}


def evaluate(scan, sbom, decision, require_fresh=False):
    config = load(POLICY)[0]
    fields(scan, "grype built scanned database sbom_sha256 findings".split())
    packages = {c["purl"] for c in load(sbom)[0]["components"] if "purl" in c}
    require(config["schema"] == 1 and scan["grype"] == config["grype"] and scan["sbom_sha256"] == digest(sbom)
            and all(row["purl"] in packages for row in scan["findings"])
            and re.fullmatch(r"https://grype[.]anchore[.]io/databases/.+sha256(?:%3A|:)[0-9a-f]{64}",
                             scan["database"]), "scan_identity")
    now = datetime.now(timezone.utc)
    built, scanned = timestamp(scan["built"]), timestamp(scan["scanned"])
    require(built <= scanned <= built + MAX_AGE and scanned <= now + timedelta(minutes=5)
            and scanned.timestamp() >= decision["joint_invocation"]["end"], "scan_window")
    if require_fresh:
        require(now <= built + MAX_AGE, "database_expired")
    return policy(scan["findings"], config["exceptions"], now if require_fresh else scanned)


def file_set(directory, expected):
    entries = list(directory.rglob("*"))
    require(not directory.is_symlink() and all(not p.is_symlink() and
            (p.is_file() or p.is_dir()) for p in entries), "unexpected_link")
    files = {p.relative_to(directory).as_posix(): p for p in entries if p.is_file()}
    require(set(files) == expected, "unexpected_file_set")
    return {name: digest(path) for name, path in sorted(files.items())}


def archive_name(arch):
    return f"modelshield-linux-{arch}.tar.gz"


def replay(directory, arch, revision, attempt):
    evidence = directory / "evidence"
    archive = directory / archive_name(arch)
    record, _ = load(evidence / "decision.json")
    require(record["revision"] == revision and record["run_attempt"] == attempt
            and record["architecture"] == arch, "mixed_candidate")
    with tempfile.TemporaryDirectory() as work:
        dist = Path(work) / "dist"
        try:
            unpack(archive, record["archive_sha256"], dist)
            proof(Namespace(
                command="verify", evidence=evidence, dist=dist, archive=archive,
                arch=arch, revision=revision, run=attempt, sha256=record["archive_sha256"],
                key_sha=digest(evidence / "public.pem"),
                static_sha=record["static_receipt_sha256"],
                gateway_image=record["gateway_image"], observations_sha=record["observations_sha256"],
            ))
            graph = reachability.analyze(dist, evidence / "final/report.json")
            graph.update(archive_sha256=record["archive_sha256"], run_attempt=attempt)
            inventory = bom(dist, record)
            inventory["dependencies"] = reachability.dependencies(graph)
            runtime = runtime_policy.report(dist, load(evidence / "joint.json", 2 << 20)[0])
            return record, inventory, graph, reproducible.measure(dist, revision, arch), runtime
        finally:
            for folder in (dist, dist / "bin", dist / "licenses"):
                if folder.is_dir():
                    folder.chmod(0o700)


def release(root, revision, ref, attempt, *, scanner=None, fresh=False):
    require(hex_id(revision, 40) and re.fullmatch(r"[1-9]\d*:[1-9]\d*", attempt)
            and ref.startswith("refs/heads/"), "source_identity")
    targets = {}
    database = None
    for arch in ARCHES:
        directory = root / arch
        expected = {archive_name(arch), "rebuild.json"} | {"evidence/" + f for f in EVIDENCE}
        sbom = directory / "bom.cdx.json"
        risk = directory / "risk.json"
        if scanner:
            file_set(directory, expected)
        decision, inventory, graph, measurement, runtime = replay(directory, arch, revision, attempt)
        receipt = load(directory / "rebuild.json")[0]
        if scanner:
            dump(sbom, inventory)
            result = subprocess.run([scanner, "sbom:" + str(sbom), "--distro", "debian:13",
                                     "-o", "json"], stdout=subprocess.PIPE, check=True, timeout=180)
            dump(risk, normalize(json.loads(result.stdout), sbom))
        require(load(sbom)[0] == inventory, "sbom_drift")
        scan = load(risk, 4 << 20)[0]
        raw = evaluate(scan, sbom, decision, fresh)
        scanned = timestamp(scan["scanned"])
        when = datetime.now(timezone.utc) if fresh else scanned
        blockers = blockers_for(scan["findings"], load(POLICY)[0]["exceptions"], when)
        reports, valid = remediation.derive(arch, inventory, scan, decision, blockers, scanned, when)
        reachability.annotate(reports, graph)
        rebuild = reproducible.evaluate(measurement, receipt, scan, scanned.timestamp(), attempt)
        if fresh:
            require(when.timestamp() - receipt["apt"]["checked"] <= 86400, "apt_expired")
        if scanner:
            print(arch, measurement["programs"], measurement["tree_sha256"], rebuild["regression"])
        reports["reproducibility.json"] = rebuild
        reports["isolation.json"] = runtime
        for name, data in reports.items():
            if scanner:
                dump(directory / name, data)
            require(load(directory / name, 4 << 20)[0] == data, "remediation_drift")
        outcome = remediation.outcome(raw, reports, valid)
        reproducible.gate(outcome, rebuild)
        identity = (scan["database"], scan["built"])
        require(database is None or database == identity, "mixed_databases")
        database = identity
        targets[arch] = {
            "files": file_set(directory, expected | remediation.OUTPUTS | {"bom.cdx.json", "risk.json"}),
            "policy": outcome, "gateway_image": decision["gateway_image"],
            "modelshield_image": decision["modelshield_image"],
        }
    return {"schema": 11, "isolation_policy_sha256": digest(runtime_policy.POLICY),
            "rebuild_baseline_sha256": digest(reproducible.BASELINE),
            "footprint_sha256": digest(reachability.BASELINE),
            "baseline_index_sha256": remediation.INDEX_SHA,
            "review_sha256": digest(remediation.REVIEW), "repository": REPO, "revision": revision, "ref": ref,
            "run_attempt": attempt, "policy_sha256": digest(POLICY), "targets": targets,
            "status": "eligible" if all(t["policy"]["status"] == "eligible"
                                       for t in targets.values()) else "blocked"}


if __name__ == "__main__":
    import os

    root = Path("delivery")
    result = release(root, os.environ["GITHUB_SHA"], os.environ["GITHUB_REF"],
                     os.environ["GITHUB_RUN_ID"] + ":" + os.environ["GITHUB_RUN_ATTEMPT"],
                     scanner=sys.argv[1], fresh=True)
    dump(root / "release-index.json", result)
    print(json.dumps({a: v["policy"] for a, v in result["targets"].items()}))
