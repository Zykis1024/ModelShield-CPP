"""Fresh unsigned policy replay. A passing rehearsal confers no publishing rights."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import candidate_comparison
import joint_gate
import request_trace
import risk_review
import supply
from guard_contract import fields, hex_id, load, require


def identical(left, right):
    # JSON numbers and booleans must not compare equal through Python coercion.
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(
        right, sort_keys=True, allow_nan=False)


def bind(index, pin, comparison, expected):
    policy = load(joint_gate.LOCK)[0]
    tool = comparison["comparison_tool_sha256"]
    require(hex_id(tool), "comparison_tool")
    wanted = dict(schema=1, revision=index["revision"], run_attempt=index["run_attempt"],
                  index_sha256=pin, comparison_revision=candidate_comparison.SOURCE,
                  comparison_tool_sha256=tool, gateway_revision=policy["gateway_revision"],
                  published_revision=policy["binaryguard_revision"],
                  dependency_status=index["status"], targets=expected)
    require(identical(comparison, wanted), "comparison_mismatch")


def replay(root, pin, receipt, receipt_pin, revision, ref, attempt):
    index, actual = load(root / "release-index.json")
    comparison, measured = load(receipt)
    require(actual == pin and measured == receipt_pin, "independent_pins")
    fields(index["targets"], supply.ARCHES)
    require(index["revision"] == revision and index["ref"] == ref
            and index["run_attempt"] == attempt, "run_mismatch")
    names = {"release-index.json"}
    for arch in supply.ARCHES:
        names.update(arch + "/" + name for name in index["targets"][arch]["files"])
    supply.file_set(root, names)
    regenerated = supply.release(root, revision, ref, attempt, fresh=True)
    require(identical(regenerated, index), "fresh_replay_mismatch")
    summary = risk_review.snapshot(root, pin)
    expected, held = {}, {}
    for arch in supply.ARCHES:
        evidence = root / arch / "evidence"
        data = index["targets"][arch]
        trace = request_trace.index(evidence, data["files"]["evidence/decision.json"])
        report, digest = load(evidence / "final/report.json")
        programs = {r["path"]: r["sha256"] for r in report["artifacts"]}
        require(len(programs) == 2 and digest == data["files"]["evidence/final/report.json"],
                "comparison_coverage")
        expected[arch] = dict(programs=programs, observations=trace["counts"], policy=data["policy"])
        row = summary["targets"][arch]
        held[arch] = dict(policy=row["policy"], pending=sorted(row["pending"]),
                          expires=row["review_expires"], scanned=row["scan_time"])
    bind(index, pin, comparison, expected)
    return dict(schema=1, revision=revision, ref=ref, run_attempt=attempt, index_sha256=pin,
                comparison_sha256=receipt_pin, status=index["status"], targets=held)


def emit(output, **args):
    # An inherited file descriptor can carry native verification diagnostics.
    # Only the explicit file is a machine-readable receipt.
    result = replay(**args)
    if output is not None:
        supply.dump(output, result)
    else:
        print(json.dumps(result, sort_keys=True, indent=2))
    return result["status"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("pin")
    parser.add_argument("receipt", type=Path)
    parser.add_argument("receipt_pin")
    parser.add_argument("revision")
    parser.add_argument("ref")
    parser.add_argument("attempt")
    parser.add_argument("--output", type=Path, help="create a new standalone JSON receipt")
    parser.add_argument("--require-eligible", action="store_true")
    args = vars(parser.parse_args())
    strict = args.pop("require_eligible")
    state = emit(**args)
    if strict and state != "eligible":
        raise SystemExit(1)
