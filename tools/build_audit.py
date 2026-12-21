"""Cross-check the two fresh Clang builds against their actual ELF products."""
import argparse
import json
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from candidate_comparison import SOURCE, layout, run
from guard_contract import ROOT, POLICY, fields, hex_id, load, require
from release import digest

CORE = {"src/" + name + ".cpp" for name in
        ("version", "manifest", "package", "signature", "trust", "sealed_stream", "verified_input")}
PROGRAMS = {
    "cli": {"modelshield_core": CORE, "modelshield-cli": {"apps/cli.cpp"}},
    "server": {"modelshield_core": CORE, "modelshield_inference": {"inference/engine.cpp"},
               "modelshield_secure": {"inference/secure_model.cpp"},
               "modelshield_service": {"server/service.cpp"}, "modelshield-server": {"server/main.cpp"}},
}


def check(kind, base, data):
    targets = PROGRAMS[kind]
    fields(data["targets"], targets)
    expected = {(t, f) for t, files in targets.items() for f in files}
    ir = data["analysis"]
    require(data["schema"] == "binaryguard/cmake/v1" and ir["schema"] == "binaryguard/modules/v1"
            and ir["passed"] is True and ir["failed_units"] == []
            and len(expected) == len(data["inputs"]) == len(ir["units"]), "inventory")
    for row, unit in zip(data["inputs"], ir["units"], strict=True):
        identity = row["target"], row["source"]
        require(identity in expected and row["source_sha256"] == digest(ROOT / identity[1])
                and hex_id(row["command_sha256"]) and hex_id(row["object_sha256"])
                and unit["ir_sha256"] == row["ir_sha256"], "source_mismatch")
        expected.remove(identity)
    for stage in [*ir["units"], ir["linked"], ir["optimized"]]:
        require(stage["passed"] is True and stage["llvm"] == 18 and hex_id(stage["ir_sha256"])
                and stage["definitions"] > 0 and stage["definitions"] == stage["strong"] + stage["required"]
                and stage["unspecified"] == stage["basic"] == 0, "ir_policy")
    program = "modelshield-" + kind
    for name, item in data["targets"].items():
        path = base / item["path"]
        require(path.resolve().is_relative_to(base.resolve()) and not path.is_symlink() and
                item["sha256"] == digest(path), "product_drift")
        require(item["kind"] == ("EXECUTABLE" if name == program else "STATIC_LIBRARY"), "target_kind")
    target = data["targets"][program]
    require(target["path"] == program and set(targets)-{program} <= set(target["dependencies"]), "link_gap")
    return base / program, target["sha256"]


def verify(bg, work, kind):
    data, pin = load(work / (kind + ".json"))
    path, sha = check(kind, work / kind, data)
    tool = bg / "build/release/binaryguard"
    abi = json.loads(run(tool, "abi", path))
    require(abi["architecture"] in ("amd64", "arm64"), "invalid_machine")
    layout(abi, abi["architecture"], sha)
    policy = load(bg / "policies/standalone.json")[0]
    # The Ubuntu Clang driver links libm on both programs. Scope this to the diagnostic build.
    policy["allow"] = sorted(set(load(POLICY)[0]["common"] + ["libm.so.6"]
                                 + (["libssl.so.3"] if kind == "server" else [])))
    with tempfile.TemporaryDirectory() as tmp:
        rules = Path(tmp) / "rules.json"
        rules.write_text(json.dumps(policy, sort_keys=True))
        scan = json.loads(run(tool, "scan", "--policy", rules, path))
        artifact, = scan["artifacts"]
        require(scan["decision"] == artifact["decision"] == "pass" and
                artifact["sha256"] == sha == digest(path) and
                set(artifact["rules"]) == set(policy["rules"]) and
                all(r["status"] == "pass" for r in artifact["rules"].values()), "scan_mismatch")
    return dict(evidence_sha256=pin, abi=abi, scan=scan, units=len(data["inputs"]),
                optimized=data["analysis"]["optimized"]["definitions"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaryguard", type=Path)
    parser.add_argument("work", type=Path)
    args = parser.parse_args()
    results = {k: verify(args.binaryguard, args.work, k) for k in PROGRAMS}
    print(json.dumps(dict(schema=1, auditor=SOURCE, products=results), sort_keys=True))
