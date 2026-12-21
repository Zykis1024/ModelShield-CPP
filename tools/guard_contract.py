"""BinaryGuard v1 boundary. No report can grant release authority by itself."""

import hashlib
import json
import math
import platform
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = ROOT / "contracts/binaryguard/v1"
POLICY = CONTRACT / "policy.json"
LOCK = CONTRACT / "lock.json"
LIMIT = 128 * 1024
CODES = {"pass": 0, "reject": 1, "error": 2}
RULES = {"elf.pie", "elf.full_relro", "elf.nx_stack", "elf.no_search_path", "elf.dependencies"}


class Failure(ValueError):
    """Only fixed reason codes may cross the CLI boundary."""


def require(condition, reason):
    if not condition:
        raise Failure(reason)


def fields(value, keys):
    require(isinstance(value, dict) and set(value) == set(keys), "unexpected_fields")


def hex_id(value, size=64):
    return isinstance(value, str) and re.fullmatch(f"[a-f0-9]{{{size}}}", value) is not None


def run_attempt(value):
    # Run and attempt IDs have one canonical, positive ASCII spelling.
    return isinstance(value, str) and re.fullmatch(r"[1-9][0-9]*:[1-9][0-9]*", value) is not None


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate_key")
    return result


def nonfinite(_):
    raise Failure("invalid_number")


def finite_float(token):
    value = float(token)
    require(math.isfinite(value), "invalid_number")
    return value


def load(path, limit=LIMIT):
    require(not path.is_symlink() and path.is_file(), "missing_or_unsafe_file")
    with path.open("rb") as source:
        data = source.read(limit + 1)
    require(0 < len(data) <= limit, "invalid_size")
    try:
        obj = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=unique,
            parse_float=finite_float,
            parse_constant=nonfinite,
        )
    except Failure:
        raise
    except (ValueError, RecursionError):
        raise Failure("invalid_json") from None
    require(isinstance(obj, dict), "invalid_object")
    return obj, hashlib.sha256(data).hexdigest()


def version_one(data):
    require(type(data.get("schema")) is int and data["schema"] == 1, "unknown_schema")


def tool_architecture():
    # The auditor runs on the host CPU, independent of the inspected ELF target.
    arch = {"aarch64": "arm64", "arm64": "arm64", "x86_64": "amd64", "amd64": "amd64"}
    host = arch.get(platform.machine().lower())
    require(host is not None, "unsupported_tool_host")
    return host


def configuration(*, replay_arch=None):
    # Executing a tool always uses the host lock. Offline replay checks the
    # original native runner's pin, including when verified on another CPU.
    arch = tool_architecture() if replay_arch is None else replay_arch
    require(arch in ("amd64", "arm64"), "unsupported_tool_host")
    path = LOCK if arch == "arm64" else CONTRACT / "lock.amd64.json"
    lock, _ = load(path)
    fields(lock, ("schema", "binaryguard", "policy_sha256"))
    version_one(lock)
    policy, sha = load(POLICY)
    require(lock["policy_sha256"] == sha, "policy_changed")
    version_one(policy)
    require(
        set(policy["rules"]) == RULES and len(policy["rules"]) == len(RULES), "invalid_rule_set"
    )
    pin = lock["binaryguard"]
    if pin is not None:
        fields(pin, ("version", "sha256"))
        require(
            hex_id(pin["sha256"]) and re.fullmatch(r"[0-9]+[.][0-9]+[.][0-9]+", pin["version"]),
            "invalid_tool_pin",
        )
    return policy, lock


def inventory(manifest, policy):
    version_one(manifest)
    fields(
        manifest,
        "schema platform architecture revision version binaryguard artifacts runtime "
        "base packages compiler cmake flags llama_cpp".split(),
    )
    arch = manifest["architecture"]
    require(
        manifest["platform"] == policy["platform"]
        and arch in policy["architectures"]
        and manifest["binaryguard"] == "pending"
        and hex_id(manifest["revision"], 40)
        and re.fullmatch(r"[0-9]+[.][0-9]+[.][0-9]+", manifest["version"]),
        "invalid_target",
    )
    programs = {}
    for row in manifest["artifacts"]:
        fields(
            row,
            "path role platform architecture revision version build_id bytes sha256 needed".split(),
        )
        path = row["path"]
        require(path in policy["programs"] and path not in programs, "unexpected_program")
        config = policy["programs"][path]
        require(
            row["role"] == config["role"]
            and hex_id(row["build_id"], 40)
            and hex_id(row["sha256"])
            and type(row["bytes"]) is int
            and row["bytes"] > 0
            and all(
                row[k] == manifest[k] for k in ("platform", "architecture", "revision", "version")
            ),
            "program_identity",
        )
        libs = row["needed"]
        allowed = set(policy["common"] + config["additional"] + [policy["loaders"][arch]])
        require(
            isinstance(libs, list)
            and libs
            and len(libs) == len(set(libs))
            and set(libs) <= allowed,
            "unexpected_dependency",
        )
        programs[path] = row
    fields(programs, policy["programs"])
    return programs


def validate(
    report, exit_code, *, mode, version, run_id, start, end, manifest_sha, policy_sha, programs
):
    """Verify identity, freshness and full coverage, then recompute both decisions."""
    fields(
        report,
        "schema run_type run_id created_at tool policy_sha256 manifest_sha256 decision artifacts".split(),
    )
    version_one(report)
    require(mode in ("fixture", "audit") and report["run_type"] == mode, "wrong_run_type")
    require(hex_id(run_id, 32) and report["run_id"] == run_id, "wrong_run")
    timestamp = report["created_at"]
    require(type(timestamp) is int and 0 < start <= timestamp <= end <= start + 120, "stale_report")
    require(
        report["tool"] == {"name": "binaryguard", "version": version}
        and (
            (mode == "fixture" and version == "0.0.0-fixture")
            or (mode == "audit" and re.fullmatch(r"[0-9]+[.][0-9]+[.][0-9]+", version))
        ),
        "tool_mismatch",
    )
    require(hex_id(policy_sha) and report["policy_sha256"] == policy_sha, "policy_mismatch")
    require(hex_id(manifest_sha) and report["manifest_sha256"] == manifest_sha, "manifest_mismatch")
    decision = report["decision"]
    require(
        type(exit_code) is int and decision in CODES and CODES[decision] == exit_code,
        "exit_mismatch",
    )
    items = report["artifacts"]
    if decision == "error":
        require(items == [], "partial_error")
        return "error"
    require(isinstance(items, list) and len(items) == len(programs) > 0, "coverage")
    seen = set()
    rejected = False
    for item in items:
        fields(item, ("path", "build_id", "sha256", "decision", "rules"))
        path = item["path"]
        require(path in programs and path not in seen, "coverage")
        seen.add(path)
        require(
            all(item[k] == programs[path][k] for k in ("build_id", "sha256")), "artifact_mismatch"
        )
        rules = item["rules"]
        fields(rules, RULES)
        require(all(v in ("pass", "reject") for v in rules.values()), "invalid_rule_result")
        failed = "reject" in rules.values()
        require(item["decision"] == ("reject" if failed else "pass"), "item_decision")
        rejected |= failed
    require(decision == ("reject" if rejected else "pass"), "aggregate_decision")
    return decision
