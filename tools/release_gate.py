"""Check a tested development candidate or require a fresh pinned BinaryGuard run."""

import argparse
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from guard_contract import (
    CODES,
    CONTRACT,
    POLICY,
    ROOT,
    Failure,
    configuration,
    hex_id,
    inventory,
    tool_architecture,
    load,
    require,
    validate,
)
import runtime_policy
from release import digest, verify
from reachability import analyze as analyze_libraries, native_recheck

sys.path.insert(0, str(ROOT / "integration/modelshield"))
from report import analyze


def schema_check(kind, value):
    # Required for audited releases, optional for development-only receipt generation.
    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        raise Failure("schema_validator_unavailable") from None
    schema, _ = load(CONTRACT / (kind + ".schema.json"))
    require(Draft202012Validator(schema).is_valid(value), "schema_mismatch")


def inspect_elf(path, row, policy):
    # Never execute a candidate program. Use GNU readelf on the final stripped file.
    text = subprocess.check_output(
        ["readelf", "-W", "-h", "-l", "-n", "-d", path],
        text=True,
        stderr=subprocess.DEVNULL,
        timeout=20,
        env={"LC_ALL": "C", "PATH": os.defpath},
    )
    ids = re.findall(r"Build ID: ([0-9a-f]+)", text)
    libs = sorted(re.findall(r"Shared library: \[([^\]]+)\]", text))
    require(ids == [row["build_id"]] and libs == sorted(row["needed"]), "elf_metadata_mismatch")
    interpreter = re.findall(r"Requesting program interpreter: ([^\]]+)\]", text)
    arch = row["architecture"]
    prefix = "/lib64/" if arch == "amd64" else "/lib/"
    require(interpreter == [prefix + policy["loaders"][arch]], "unexpected_interpreter")
    require(
        re.search(r"Type:\s+DYN\b", text)
        and re.search(r"\(FLAGS_1\).*\bPIE\b", text)
        and "GNU_RELRO" in text
        and "BIND_NOW" in text
        and re.findall(r"GNU_STACK\s+.*?\s([RWE]+)\s+", text) == ["RW"]
        and "(RPATH)" not in text
        and "(RUNPATH)" not in text,
        "elf_flags",
    )
    return {
        "path": row["path"],
        "build_id": ids[0],
        "sha256": row["sha256"],
        "needed": libs,
        "interpreter": interpreter[0],
    }


def joint_evidence(path, revision, candidate, receipt):
    data, sha = load(path, 2 << 20)
    require(
        data["gateway_revision"] == revision
        and hex_id(revision, 40)
        and data["modelshield_revision"] == candidate["revision"]
        and data["modelshield_version"] == candidate["version"]
        and data["architecture"] == candidate["architecture"]
        and data["config_digest"] == candidate["config_digest"]
        and data["modelshield_image"] == candidate["local_image_id"]
        and data["runtime_sha256"] == receipt["runtime_sha256"]
        and data["model_sha256"] == receipt["model_sha256"]
        and data["binaryguard"] == "pending",
        "joint_identity",
    )
    require(
        hex_id(data["manifest_sha256"])
        and hex_id(data["payload_sha256"])
        and all(
            re.fullmatch("sha256:[0-9a-f]{64}", data[k])
            for k in ("gateway_image", "modelshield_image")
        ),
        "joint_digest",
    )
    required = {"run.py", "peer.py"}
    require(set(data["harness"]) in (required, required | {"recheck.py"},
                                     required | {"current.py", "rollout.py", "consensus.py", "identity.py", "dataplane.py", "workload.py",
                                     "checkpoint.py", "issuer_ha.py", "failover.py"}), "harness_mismatch")
    for name in data["harness"]:
        require(
            data["harness"][name] == digest(ROOT / "integration/modelshield" / name),
            "harness_mismatch",
        )
    for case in ("valid", "invalid"):
        runtime_policy.validate(data[case].get("isolation"))
    summary = analyze(data)
    return {
        "observations_sha256": sha,
        "gateway_revision": revision,
        "http": data["http"],
        "gateway_image": data["gateway_image"],
        "modelshield_image": data["modelshield_image"],
        "package_manifest_sha256": data["manifest_sha256"],
        "payload_sha256": data["payload_sha256"],
        "pairs": data["pairs"],
        "summary": summary,
    }


def invoke(tool, pin, dist, programs, receipt):
    require(pin is not None, "binaryguard_unpinned")
    require(
        tool is not None
        and tool.is_absolute()
        and not tool.is_symlink()
        and tool.is_file()
        and digest(tool) == pin["sha256"],
        "tool_digest",
    )
    require(os.access(tool, os.X_OK), "tool_unavailable")
    run_id = secrets.token_hex(16)
    with tempfile.TemporaryDirectory() as tmp:
        report_path = Path(tmp) / "report.json"
        started = int(time.time())
        result = subprocess.run(
            [
                tool,
                "audit",
                "--manifest",
                dist / "artifacts.json",
                "--policy",
                POLICY,
                "--run-id",
                run_id,
                "--output",
                report_path,
            ],
            cwd=tmp,
            env={"PATH": os.defpath, "LC_ALL": "C"},
            timeout=120,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        ended = int(time.time())
        report, sha = load(report_path)
        schema_check("report", report)
        decision = validate(
            report,
            result.returncode,
            mode="audit",
            version=pin["version"],
            run_id=run_id,
            start=started,
            end=ended,
            manifest_sha=receipt["manifest_sha256"],
            policy_sha=receipt["policy_sha256"],
            programs=programs,
        )
        require(
            digest(tool) == pin["sha256"] and digest(POLICY) == receipt["policy_sha256"],
            "tool_or_policy_changed",
        )
        raw = report_path.read_bytes()
        require(hashlib.sha256(raw).hexdigest() == sha, "report_changed")
        receipt["invocation"] = {
            "host_architecture": tool_architecture(),
            "run_id": run_id,
            "start": started,
            "end": ended,
            "exit": result.returncode,
        }
        return decision, raw, sha


def run(args):
    dist = args.dist.resolve()
    output = args.out.resolve()
    require(
        not args.dist.is_symlink()
        and dist.is_dir()
        and output != dist
        and dist not in output.parents,
        "invalid_directory",
    )
    require(not output.exists(), "output_exists")
    policy, lock = configuration()
    if args.mode == "audit":
        require(lock["binaryguard"] is not None, "binaryguard_unpinned")
    manifest, sha = load(dist / "artifacts.json")
    programs = inventory(manifest, policy)
    require(hex_id(args.revision, 40) and args.revision == manifest["revision"], "wrong_revision")
    if args.target_architecture:
        require(manifest["architecture"] == args.target_architecture, "wrong_target")
    if args.mode == "audit" or args.schemas:
        schema_check("manifest", manifest)
    metadata, _ = load(dist / "release.json")
    require(metadata["tested"] is True, "untested_candidate")
    acceptance, _ = load(dist / "acceptance.json")
    candidate = verify(dist, args.revision)
    runtime_policy.candidate(dist, acceptance)
    inputs, _ = load(ROOT / "inference/lock.json")
    require(manifest["llama_cpp"] == inputs["llama_cpp"], "unexpected_llama")
    model = inputs["model"]
    require(acceptance["model_sha256"] == model["sha256"], "unexpected_model")
    receipt = {
        "schema": 1,
        "mode": args.mode,
        "binaryguard": "pending",
        "audited_release": False,
        "revision": args.revision,
        "architecture": candidate["architecture"],
        "version": candidate["version"],
        "config_digest": candidate["config_digest"],
        "model_sha256": model["sha256"],
        "manifest_sha256": sha,
        "checksums_sha256": digest(dist / "SHA256SUMS"),
        "runtime_sha256": digest(dist / "runtime.tar"),
        "policy_sha256": lock["policy_sha256"],
        "tool": lock["binaryguard"],
        "report_sha256": None,
        "joint": None,
    }
    if args.joint:
        receipt["joint"] = joint_evidence(args.joint, args.gateway_revision, candidate, receipt)
        if args.mode == "audit":
            joint = receipt["joint"]
            require(joint["gateway_image"] == args.gateway_image, "gateway_image_mismatch")
            require(joint["observations_sha256"] == args.joint_sha256, "joint_digest_mismatch")
    receipt["readelf"] = [inspect_elf(dist / p, row, policy) for p, row in programs.items()]
    native_recheck(dist)
    analyze_libraries(dist)
    raw, code = None, 0
    if args.mode == "audit":
        decision, raw, report_sha = invoke(args.tool, lock["binaryguard"], dist, programs, receipt)
        receipt.update(
            binaryguard=decision, report_sha256=report_sha, audited_release=decision == "pass"
        )
        code = CODES[decision]
    # Recheck the entire delivery, including nested image contents, before issuing evidence.
    require(
        verify(dist, args.revision) == candidate
        and digest(dist / "SHA256SUMS") == receipt["checksums_sha256"]
        and digest(dist / "artifacts.json") == sha
        and configuration() == (policy, lock)
        and (not args.joint or digest(args.joint) == receipt["joint"]["observations_sha256"]),
        "inputs_changed",
    )
    output.mkdir(parents=True, exist_ok=False)
    if raw is not None:
        (output / "report.json").write_bytes(raw)
    with (output / "receipt.json").open("x") as out:
        json.dump(receipt, out, indent=2)
        out.write("\n")
    print(
        json.dumps(
            {
                "mode": args.mode,
                "binaryguard": receipt["binaryguard"],
                "audited_release": receipt["audited_release"],
            }
        )
    )
    return code


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("candidate", "audit"))
    parser.add_argument("--dist", type=Path, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument(
        "--schemas", action="store_true", help="also enforce JSON Schema for candidates"
    )
    parser.add_argument("--tool", type=Path)
    parser.add_argument("--joint", type=Path)
    parser.add_argument("--gateway-revision")
    parser.add_argument("--target-architecture", choices=("amd64", "arm64"))
    parser.add_argument("--gateway-image")
    parser.add_argument("--joint-sha256")
    args = parser.parse_args()
    if args.joint and args.mode == "audit":
        if not (args.gateway_image and args.joint_sha256 and args.target_architecture):
            parser.error("joint audit requires target architecture, gateway image and observations digest")
    elif args.gateway_image or args.joint_sha256:
        parser.error("gateway image and observations digest require a joint audit")
    if bool(args.joint) != bool(args.gateway_revision) or (args.mode == "candidate" and args.tool):
        parser.error("supply both joint arguments together, --tool only with audit")
    try:
        return run(args)
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        RecursionError,
        tarfile.TarError,
        subprocess.SubprocessError,
    ) as exc:
        reason = str(exc) if isinstance(exc, Failure) else "invalid_input_or_tool_failure"
        print(json.dumps({"error": reason, "audited_release": False}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
