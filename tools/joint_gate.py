"""Verify the CI handoffs and sign or independently replay one joint release decision."""

import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from guard_contract import (
    ROOT, Failure, configuration, hex_id, inventory, load, require, tool_architecture, validate,
)
import runtime_policy
from release import digest, sha, verify
from release_gate import joint_evidence, schema_check

LOCK = ROOT / "contracts/joint.json"
RECIPE = ROOT / "deploy/compose.yaml"


def pin():
    config, _ = load(LOCK)
    require(hex_id(config["gateway_revision"], 40)
            and hex_id(config["binaryguard_revision"], 40)
            and hex_id(config.get("binaryguard_bundled_policy_sha256"))
            and set(config["archives"]) == {"amd64", "arm64"}
            and all(hex_id(d) for d in config["archives"].values())
            and config["pairs"] == 30, "invalid_joint_lock")
    return config


def install(archive, dest):
    """Only extract the audited executable. Both expected hashes live outside the archive."""
    arch = tool_architecture()
    _, lock = configuration()
    tool = lock["binaryguard"]
    release = pin()
    require(tool and digest(archive) == release["archives"][arch], "archive_pin")
    prefix = f"binaryguard-{tool['version']}-linux-{arch}/"
    with tarfile.open(archive, "r:gz") as package:
        info = json.load(package.extractfile(prefix + "build.json"))
        member = package.getmember(prefix + "bin/binaryguard")
        require(member.isfile() and 0 < member.size == info["bytes"] <= 64 << 20
                and info["architecture"] == arch and info["system"] == "linux"
                and info["tool"]["version"] == tool["version"]
                and info["revision"] == release["binaryguard_revision"]
                and info["sha256"] == tool["sha256"]
                # Archive metadata describes the bundled example. The current
                # external policy is independently pinned by configuration().
                and info["policy_sha256"] == release["binaryguard_bundled_policy_sha256"],
                "tool_metadata")
        with dest.open("xb") as out:
            shutil.copyfileobj(package.extractfile(member), out)
    require(digest(dest) == tool["sha256"], "executable_pin")
    dest.chmod(0o555)


def unpack(archive, expected, dest, *, compare=False):
    require(hex_id(expected) and digest(archive) == expected, "candidate_digest")
    if not compare:
        dest.mkdir(mode=0o700, parents=True)
    seen = set()
    budget = 256 << 20
    with tarfile.open(archive, "r|gz") as package:
        for item in package:
            path = item.name
            require(re.fullmatch(r"dist(?:/[a-zA-Z0-9_+-][a-zA-Z0-9_.+-]*){0,2}", path)
                    and path not in seen and len(seen) < 128, "unsafe_member")
            seen.add(path)
            if item.isdir():
                require(path in ("dist", "dist/licenses", "dist/bin"), "unexpected_directory")
                continue
            require(item.isfile() and 0 < item.size <= budget, "unsafe_file")
            budget -= item.size
            file = dest / path.removeprefix("dist/")
            if compare:
                require(file.is_file() and not file.is_symlink()
                        and sha(package.extractfile(item)) == digest(file), "delivery_mismatch")
                continue
            file.parent.mkdir(exist_ok=True)
            with file.open("xb") as out:
                shutil.copyfileobj(package.extractfile(item), out)
            file.chmod(0o555 if path.startswith("dist/bin/") else 0o444)
    require(digest(archive) == expected, "archive_changed")
    if compare:
        require(all("dist/" + f.relative_to(dest).as_posix() in seen
                    for f in dest.rglob("*") if f.is_file()), "delivery_incomplete")
        return
    for folder in (dest / "bin", dest / "licenses", dest):
        folder.chmod(0o555)


def candidate(dist, revision, architecture):
    image = verify(dist, revision)
    require(hex_id(revision, 40) and image["tested"] is True
            and image["architecture"] == architecture
            and image["image_tag"] == f"modelshield:{image['version']}-{revision[:12]}"
            and re.fullmatch(r"sha256:[a-f0-9]{64}", image["local_image_id"])
            and digest(dist / "compose.yaml") == digest(RECIPE), "candidate_identity")
    return image


def audit_record(dist, path, image):
    policy, lock = configuration(replay_arch=image["architecture"])
    manifest, manifest_sha = load(dist / "artifacts.json")
    receipt, sha = load(path / "receipt.json")
    report, report_sha = load(path / "report.json")
    schema_check("manifest", manifest)
    schema_check("report", report)
    programs = inventory(manifest, policy)
    invocation = receipt["invocation"]
    require(receipt["schema"] == 1 and receipt["mode"] == "audit"
            and receipt["audited_release"] is True and receipt["binaryguard"] == "pass"
            and all(receipt[key] == image[key] for key in
                    ("revision", "architecture", "config_digest", "version"))
            and receipt["checksums_sha256"] == digest(dist / "SHA256SUMS")
            and receipt["runtime_sha256"] == digest(dist / "runtime.tar")
            and receipt["model_sha256"] == load(ROOT / "inference/lock.json")[0]["model"]["sha256"]
            and receipt["manifest_sha256"] == manifest_sha
            and receipt["report_sha256"] == report_sha
            and receipt["policy_sha256"] == lock["policy_sha256"]
            and receipt["tool"] == lock["binaryguard"]
            and invocation["host_architecture"] == image["architecture"]
            and invocation["exit"] == 0, "audit_identity")
    decision = validate(report, invocation["exit"], mode="audit",
                        version=lock["binaryguard"]["version"], run_id=invocation["run_id"],
                        start=invocation["start"], end=invocation["end"],
                        manifest_sha=manifest_sha, policy_sha=lock["policy_sha256"],
                        programs=programs)
    require(decision == "pass", "audit_rejected")
    return receipt, sha


def static_gate(dist, evidence, image, expected):
    record, sha = audit_record(dist, evidence / "static", image)
    require(record["joint"] is None and sha == expected, "static_receipt")
    return record


def statement(args):
    dist, evidence = args.dist, args.evidence
    unpack(args.archive, args.sha256, dist, compare=True)
    image = candidate(dist, args.revision, args.arch)
    first = static_gate(dist, evidence, image, args.static_sha)
    final, final_sha = audit_record(dist, evidence / "final", image)
    a, b = first["invocation"], final["invocation"]
    require(a["run_id"] != b["run_id"] and a["end"] <= b["start"]
            and first["readelf"] == final["readelf"], "audit_replay")
    observations = evidence / "joint.json"
    live, sha = load(observations, 2 << 20)
    config = pin()
    require(args.observations_sha == sha and live["gateway_image"] == args.gateway_image
            and live["pairs"] == config["pairs"] and "current.py" in live["harness"]
            and live["model_version"] == "v1" and live["gateway_mode"] == "native"
            and live["threads"] == 2 and live["max_tokens"] == 16, "live_identity")
    runtime_policy.continuous(live)
    runtime_policy.rollout(live)
    runtime_policy.consensus(live)
    checked = joint_evidence(observations, config["gateway_revision"], image, final)
    require(final["joint"] == checked, "joint_mismatch")
    require(re.fullmatch(r"[1-9][0-9]*:[1-9][0-9]*", args.run), "invalid_attempt")
    return {
        "schema": 1, "decision": "pass", "repository": "Zykis1024/ModelShield-CPP",
        "run_attempt": args.run, "revision": args.revision, "architecture": args.arch,
        "archive_sha256": args.sha256, "checksums_sha256": first["checksums_sha256"],
        "manifest_sha256": first["manifest_sha256"], "runtime_sha256": first["runtime_sha256"],
        "config_digest": image["config_digest"], "modelshield_image": image["local_image_id"],
        "gateway_revision": config["gateway_revision"], "gateway_image": args.gateway_image,
        "binaryguard_revision": config["binaryguard_revision"], "tool": first["tool"],
        "tool_archive_sha256": config["archives"][args.arch],
        "policy_sha256": first["policy_sha256"], "model_sha256": first["model_sha256"],
        "static_receipt_sha256": args.static_sha, "joint_receipt_sha256": final_sha,
        "observations_sha256": sha, "pairs": live["pairs"],
        "static_invocation": a, "joint_invocation": b,
    }


def openssl(*args):
    subprocess.run(["openssl", *args], check=True, stdin=subprocess.DEVNULL, timeout=15)


def proof(args):
    evidence = args.evidence
    public = evidence / "public.pem"
    signed = evidence / "decision.json"
    signature = evidence / "decision.sig"
    if args.command == "seal":
        require(not any(f.exists() or f.is_symlink() for f in (public, signed, signature)),
                "existing_decision")
        data = statement(args)
        with tempfile.TemporaryDirectory() as work:
            key = Path(work) / "signing.key"
            openssl("genpkey", "-algorithm", "ED25519", "-out", key)
            openssl("pkey", "-in", key, "-pubout", "-out", public)
            with signed.open("x") as out:
                print(json.dumps(data, sort_keys=True, indent=2), file=out)
            openssl("pkeyutl", "-sign", "-rawin", "-inkey", key,
                    "-in", signed, "-out", signature)
        args.key_sha = digest(public)
    require(not public.is_symlink() and digest(public) == args.key_sha, "wrong_signer")
    openssl("pkeyutl", "-verify", "-pubin", "-inkey", public, "-rawin",
            "-in", signed, "-sigfile", signature)
    require(load(signed)[0] == statement(args), "decision_mismatch")
    print("key_sha256=" + args.key_sha)
    print("decision_sha256=" + digest(signed))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    get = commands.add_parser("install")
    get.add_argument("archive", type=Path)
    get.add_argument("dest", type=Path)
    for command in ("restore", "check-static", "seal", "verify"):
        cli = commands.add_parser(command)
        cli.add_argument("--dist", type=Path, required=True)
        cli.add_argument("--revision", required=True)
        cli.add_argument("--arch", required=True, choices=("amd64", "arm64"))
        if command != "check-static":
            cli.add_argument("--archive", type=Path, required=True)
            cli.add_argument("--sha256", required=True)
        if command != "restore":
            cli.add_argument("--evidence", type=Path, required=True)
            cli.add_argument("--static-sha", required=True)
        if command in ("seal", "verify"):
            cli.add_argument("--run", required=True)
            cli.add_argument("--observations-sha", required=True)
            cli.add_argument("--gateway-image", required=True)
        if command == "verify":
            cli.add_argument("--key-sha", required=True)
    args = parser.parse_args()
    if args.command == "install":
        install(args.archive, args.dest)
    elif args.command == "restore":
        unpack(args.archive, args.sha256, args.dist)
        candidate(args.dist, args.revision, args.arch)
    elif args.command == "check-static":
        image = candidate(args.dist, args.revision, args.arch)
        static_gate(args.dist, args.evidence, image, args.static_sha)
    else:
        proof(args)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, IndexError, tarfile.TarError,
            subprocess.SubprocessError) as exc:
        print(str(exc) if isinstance(exc, Failure) else "joint_verification_failed", file=sys.stderr)
        sys.exit(2)
