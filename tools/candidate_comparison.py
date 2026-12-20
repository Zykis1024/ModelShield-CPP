"""Cross-check the published audit against a trusted local BinaryGuard build."""

import argparse
import json
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import guard_contract as guard
import joint_gate
import request_trace
import risk_review
import supply
from guard_contract import fields, hex_id, load, require
from release import digest

SOURCE = "32197237e6188a245c7284b31a24ee13d2d74745"
CHECKS = {"canonical_interpreter", "congruent_loads", "executable_entry",
          "mapped_dynamic", "no_text_relocations", "ordered_disjoint_loads", "separate_wx_pages"}


def layout(result, arch, sha):
    fields(result, ("schema", "sha256", "architecture", "passed", "page_bytes", "checks"))
    fields(result["checks"], CHECKS)
    require(result["schema"] == "binaryguard/linux-abi/v1" and result["sha256"] == sha and
            result["architecture"] == arch and result["page_bytes"] == 4096 and
            result["passed"] is True and all(v is True for v in result["checks"].values()), "abi_mismatch")


def run(tool, *args):
    output = subprocess.run([tool, *args], capture_output=True, check=True, timeout=60)
    require(not output.stderr, "diagnostics")
    return output.stdout


def audit(tool, work, dist, arch, revision, original):
    policy, lock = guard.configuration(replay_arch=arch)
    manifest, pin = load(dist / "artifacts.json")
    programs = guard.inventory(manifest, policy)
    require(manifest["revision"] == revision and manifest["architecture"] == arch and
            original["manifest_sha256"] == pin and original["policy_sha256"] == lock["policy_sha256"]
            and original["decision"] == "pass", "wrong_target")
    run_id = secrets.token_hex(16)
    start = int(time.time())
    report = work / "comparison.json"
    require(not run(tool, "audit", "--manifest", dist / "artifacts.json", "--policy", guard.POLICY,
                    "--run-id", run_id, "--output", report), "unexpected_stdout")
    data = load(report)[0]
    require(guard.validate(data, 0, mode="audit", version=lock["binaryguard"]["version"], run_id=run_id,
                           start=start, end=int(time.time()), manifest_sha=pin,
                           policy_sha=lock["policy_sha256"], programs=programs) == "pass" and
            data["artifacts"] == original["artifacts"], "audit_disagreement")
    results = {}
    for name, item in sorted(programs.items()):
        path = dist / name
        require(digest(path) == item["sha256"], "artifact_drift")
        raw = run(tool, "abi", path)
        layout(json.loads(raw, object_pairs_hook=guard.unique, parse_constant=guard.nonfinite),
               arch, item["sha256"])
        results[name] = item["sha256"]
    return results


def compare(root, index_sha, revision, attempt, tool, source):
    require(source == SOURCE and hex_id(revision, 40), "source_pin")
    summary = risk_review.snapshot(root, index_sha)
    index, pin = load(root / "release-index.json")
    require(pin == index_sha and index["revision"] == revision and index["run_attempt"] == attempt,
            "wrong_run")
    policy = load(joint_gate.LOCK)[0]
    fingerprint = digest(tool)
    output = dict(schema=1, revision=revision, run_attempt=attempt, index_sha256=pin,
                  comparison_revision=source, comparison_tool_sha256=fingerprint,
                  gateway_revision=policy["gateway_revision"], published_revision=policy["binaryguard_revision"],
                  dependency_status=summary["status"], targets={})
    for arch in supply.ARCHES:
        folder = root / arch
        files = index["targets"][arch]["files"]
        trace = request_trace.index(folder / "evidence", files["evidence/decision.json"])
        original, sha = load(folder / "evidence/final/report.json")
        require(trace["architecture"] == arch and trace["revisions"] == {
                    "revision": revision, "gateway_revision": policy["gateway_revision"],
                    "binaryguard_revision": policy["binaryguard_revision"]} and
                trace["reports"]["joint"] == files["evidence/final/report.json"] == sha and
                len(trace["traces"]) == 16 + 2 * policy["pairs"], "trace_chain")
        archive = supply.archive_name(arch)
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp).resolve()
            dist = work / "dist"
            try:
                joint_gate.unpack(folder / archive, files[archive], dist)
                programs = audit(tool, work, dist, arch, revision, original)
            finally:
                for directory in (dist, dist / "licenses", dist / "bin"):
                    if directory.is_dir():
                        directory.chmod(0o700)
        output["targets"][arch] = dict(programs=programs, observations=trace["counts"],
                                       policy=summary["targets"][arch]["policy"])
    require(digest(tool) == fingerprint, "changed_tool")
    return output


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--tool", type=Path, required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--run", required=True)
    parser.add_argument("--index-sha256", required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(compare(args.directory, args.index_sha256, args.revision, args.run,
                                 args.tool.resolve(strict=True), args.source), sort_keys=True, indent=2))
    except (ValueError, KeyError, AttributeError, IndexError, TypeError, OSError, subprocess.SubprocessError):
        raise SystemExit("candidate comparison failed")
