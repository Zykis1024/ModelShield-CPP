"""Derive a privacy-minimized index from a previously verified joint decision."""
from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from guard_contract import ROOT, hex_id, load, require

sys.path.insert(0, str(ROOT / "integration/modelshield"))
from report import analyze


def index(folder, trusted_digest):
    decision, digest = load(folder / "decision.json")
    require(hex_id(trusted_digest) and digest == trusted_digest and
            decision["decision"] == "pass", "decision_pin")
    evidence, sha = load(folder / "joint.json", 2 << 20)
    require(sha == decision["observations_sha256"] and
            evidence["modelshield_revision"] == decision["revision"] and
            all(evidence[k] == decision[k] for k in
                ("runtime_sha256", "model_sha256", "gateway_revision", "architecture",
                 "gateway_image", "modelshield_image", "config_digest", "pairs")), "deployment")
    analyze(evidence)
    audits = {}
    for phase, name in (("static", "static"), ("final", "joint")):
        receipt, pin = load(folder / phase / "receipt.json")
        _, report_sha = load(folder / phase / "report.json")
        require(pin == decision[name + "_receipt_sha256"] and receipt["binaryguard"] == "pass"
                and receipt["invocation"] == decision[name + "_invocation"]
                and receipt["report_sha256"] == report_sha
                and all(receipt[k] == decision[k] for k in
                        ("architecture", "manifest_sha256", "runtime_sha256", "revision",
                         "model_sha256", "policy_sha256", "tool")), "audit_chain")
        audits[name] = report_sha
        if name == "joint":
            joint = receipt["joint"]
            require(joint["observations_sha256"] == sha
                    and joint["package_manifest_sha256"] == evidence["manifest_sha256"]
                    and joint["payload_sha256"] == evidence["payload_sha256"], "model_chain")
    traces = project(evidence, digest)
    return {"schema": "modelshield/request-trace/v1", "decision_sha256": digest,
            "architecture": decision["architecture"], "reports": audits,
            "revisions": {k: decision[k] for k in
                          ("revision", "gateway_revision", "binaryguard_revision")},
            "artifacts_sha256": decision["manifest_sha256"],
            "package_sha256": evidence["manifest_sha256"],
            "counts": dict(Counter(traces.values())), "traces": traces}


def project(data, digest):
    traces = {}

    def record(rid, outcome, direct=False):
        pattern = (r"direct-[a-f0-9]{32}" if direct else
                   r"[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}")
        require(re.fullmatch(pattern, rid), "request_shape")
        key = hashlib.sha256(("ms-trace-v1:" + digest + ":" + rid).encode()).hexdigest()
        require(key not in traces, "duplicate_trace")
        traces[key] = outcome

    for section in ("valid", "invalid"):
        scenario = data[section]
        record(scenario["mock_control"], "mock")
        for row in scenario["requests"]:
            denied = row["case"] in ("unauthorized", "input_blocked", "stream")
            refused = row["case"] in ("busy", "bad_signature")
            direct = row["via"] == "direct"
            require(row["via"] in ("gateway", "direct") and
                    ("upstream_ms" in row) == (not denied and not direct) and
                    ("occupied_ms" in row) == (not denied and not refused), "span_topology")
            for key in ("ms", "upstream_ms", "occupied_ms"):
                if key in row:
                    value = row[key]
                    require(type(value) in (int, float) and math.isfinite(value)
                            and value >= 0, "span_time")
            if denied:
                outcome = "gateway_rejected"
            elif refused:
                outcome = "engine_refused"
            elif row["case"] == "context":
                outcome = "context_rejected"
            else:
                require(row["status"] == 200, "completion_status")
                outcome = "direct_completed" if direct else "gateway_completed"
            record(row["request_id"], outcome, direct)
    record(data["valid"]["disconnect"]["request_id"], "cancelled")
    require(len(traces) == 16 + 2 * data["pairs"], "trace_count")
    return dict(sorted(traces.items()))


if __name__ == "__main__":
    try:
        result = index(Path(sys.argv[1]), sys.argv[2])
        print(json.dumps(result, sort_keys=True, indent=2))
    except (ValueError, KeyError, TypeError, IndexError, OSError, OverflowError):
        raise SystemExit("trace verification failed")
