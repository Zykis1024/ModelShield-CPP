"""Read-only triage of evaluated deliveries. Never grants release authority."""

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import remediation
import supply
from guard_contract import fields, hex_id, load, require


def target(folder, index, arch):
    entry = index["targets"][arch]
    files = entry["files"]

    def read(name):
        obj, pin = load(folder / name, 4 << 20)
        require(pin == files[name], "report_pin")
        return obj

    require(not folder.is_symlink(), "unsafe_target")
    scan = read("risk.json")
    packages = remediation.components(read("bom.cdx.json"))
    decision = read("evidence/decision.json")
    report = read("remediation.json")
    vex = read("openvex.json")
    policy = entry["policy"]
    require(not (folder / "evidence").is_symlink() and
            decision["architecture"] == report["architecture"] == arch and
            decision["revision"] == index["revision"] and
            decision["run_attempt"] == index["run_attempt"] and
            decision["archive_sha256"] == files[supply.archive_name(arch)] and
            decision["decision"] == "pass" and
            files["bom.cdx.json"] == report["sbom_sha256"] == scan["sbom_sha256"] and
            report["review_sha256"] == index["review_sha256"] and
            report["baseline_index_sha256"] == index["baseline_index_sha256"] and
            vex["timestamp"] == scan["scanned"], "mixed_evidence")
    observed = {}
    # Validate finding shapes without applying today's policy to an older run.
    supply.blockers_for(scan["findings"], [], supply.timestamp(scan["scanned"]))
    for row in scan["findings"]:
        key = row["id"], row["purl"]
        require(key not in observed and key[1] in packages, "ambiguous_match")
        observed[key] = row
    found_ids = {key[0] for key in observed}
    pending, fixed, seen = {}, [], set()
    expected = f"pkg:generic/modelshield-cpp@{index['revision']}?arch={arch}"
    for statement in vex["statements"]:
        advisory = statement["vulnerability"]["name"]
        products = statement["products"]
        require(advisory not in seen and len(products) == 1 and
                products[0]["@id"] == expected and
                products[0]["hashes"] == {"sha-256": decision["archive_sha256"]},
                "vex_product")
        seen.add(advisory)
        urls = [p["@id"] for p in products[0]["subcomponents"]]
        require(urls and len(urls) == len(set(urls)) and set(urls) <= packages.keys(),
                "vex_scope")
        if statement["status"] == "fixed":
            require(advisory not in found_ids and
                    report["review_active_at_scan"] is True and not report["drift"],
                    "contradicted_fix")
            fixed.append(advisory)
        else:
            require(statement["status"] == "under_investigation", "unknown_disposition")
            pending[advisory] = [
                {"purl": url, "match": observed.get((advisory, url))}
                for url in sorted(urls)
            ]
    require(sorted(pending) == report["pending"] and
            sorted(fixed) == sorted(c["id"] for c in report["changes"] if c["status"] == "fixed")
            and policy["pending_advisories"] == len(pending) and
            policy["prior_fixed"] == len(fixed) and policy["matches"] == len(observed)
            and policy["status"] in ("eligible", "blocked")
            and (policy["status"] == "blocked" or
                 not (pending or policy["blocking"] or report["drift"] or not policy["review_current"])),
            "inconsistent_policy")
    scoped = {(key, item["purl"]) for key, items in pending.items() for item in items}
    candidates = {key for key, row in observed.items()
                  if row["exploited"] or row["severity"] in ("Unknown", "Critical", "High")}
    require(type(policy["blocking"]) is int and 0 <= policy["blocking"] <= len(candidates & scoped),
            "blocking_coverage")
    for (advisory, url), row in observed.items():
        if row["severity"] in ("Unknown", "Critical") or row["exploited"]:
            require((advisory, url) in scoped,
                    "missing_mandatory_review")
    return {"pending": pending, "fixed_at_scan": sorted(fixed), "policy": policy,
            "scan_time": scan["scanned"], "database": scan["database"],
            "review_expires": report["expires"]}


def snapshot(root, trusted_sha):
    index, pin = load(root / "release-index.json")
    require(hex_id(trusted_sha) and pin == trusted_sha and not root.is_symlink(), "index_pin")
    require(index["schema"] == 12 and index["repository"] == supply.REPO and
            hex_id(index["revision"], 40) and re.fullmatch(r"[1-9]\d*:[1-9]\d*", index["run_attempt"]),
            "candidate")
    fields(index["targets"], supply.ARCHES)
    targets = {a: target(root / a, index, a) for a in supply.ARCHES}
    expected = "blocked" if any(t["policy"]["status"] == "blocked" for t in targets.values()) else "eligible"
    require(index["status"] == expected and len({t["database"] for t in targets.values()}) == 1,
            "aggregate")
    return {**{k: index[k] for k in ("revision", "run_attempt", "policy_sha256", "review_sha256", "status")},
            "index_sha256": pin, "targets": targets}


def compare(before, after):
    require(before["run_attempt"] != after["run_attempt"], "same_run")
    changes = {}
    for arch in supply.ARCHES:
        old, new = before["targets"][arch], after["targets"][arch]
        require(supply.timestamp(old["scan_time"]) <= supply.timestamp(new["scan_time"]), "time_order")
        left, right = old["pending"], new["pending"]
        gone = left.keys() - right.keys()
        changes[arch] = {
            "added": sorted(right.keys() - left.keys()),
            "persistent": sorted(left.keys() & right.keys()),
            "changed_matches": sorted(k for k in left.keys() & right.keys() if left[k] != right[k]),
            "reviewed_fixed": sorted(gone.intersection(new["fixed_at_scan"])),
            "absent_without_fix": sorted(gone.difference(new["fixed_at_scan"])),
            "database_changed": old["database"] != new["database"],
        }
    return {"previous_index_sha256": before["index_sha256"], "changes": changes,
            "inputs_changed": [k for k in ("policy_sha256", "review_sha256") if before[k] != after[k]]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("index_sha256")
    parser.add_argument("--previous", nargs=2, metavar=("DIRECTORY", "INDEX_SHA256"))
    args = parser.parse_args()
    try:
        result = snapshot(args.directory, args.index_sha256)
        if args.previous:
            result.update(compare(snapshot(Path(args.previous[0]), args.previous[1]), result))
        print(json.dumps(result, indent=2, sort_keys=True))
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, OSError, OverflowError):
        raise SystemExit("risk evidence rejected")
