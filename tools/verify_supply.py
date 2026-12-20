"""Verify an offline candidate set using an independently provisioned trust root."""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from guard_contract import Failure, hex_id, load, require
from remediation import OUTPUTS
from supply import ARCHES, EVIDENCE, REPO, archive_name, file_set, release

MAIN = "refs/heads/main"
INDEX = "release-index.json"
BUNDLE = "provenance.json"


def provenance(args, files):
    root = args.directory
    require(args.root.is_file() and not args.root.is_symlink()
            and not args.root.resolve().is_relative_to(root.resolve()), "independent_root")
    load(root / BUNDLE, 2 << 20)  # One unambiguous bundle.
    command = [
        "gh", "attestation", "verify", str((root / INDEX).resolve()),
        "--bundle", str((root / BUNDLE).resolve()), "--custom-trusted-root", str(args.root.resolve()),
        "--repo", REPO, "--source-digest", args.revision, "--source-ref", args.ref,
        "--signer-workflow", REPO + "/.github/workflows/ci.yml",
        "--deny-self-hosted-runners", "--predicate-type", "https://slsa.dev/provenance/v1",
        "--format", "json",
    ]
    with tempfile.TemporaryDirectory() as home:
        env = dict(PATH=os.environ["PATH"], HOME=home, GH_CONFIG_DIR=home, GH_TOKEN="offline",
                   GH_HOST="github.com", GH_NO_UPDATE_NOTIFIER="1", GH_PROMPT_DISABLED="1",
                   HTTPS_PROXY="http://127.0.0.1:1", HTTP_PROXY="http://127.0.0.1:1")
        result = subprocess.run(command, env=env, cwd=home, check=False, capture_output=True, timeout=45)
    require(result.returncode == 0, "invalid_provenance")
    verified = json.loads(result.stdout)
    require(len(verified) == 1, "ambiguous_provenance")
    statement = verified[0]["verificationResult"]["statement"]
    subjects = statement["subject"]
    names = [INDEX] + [f"{a}/{archive_name(a)}" for a in ARCHES]
    expected = {Path(name).name: files[name] for name in names}
    require(len(subjects) == len(expected) and
            {Path(s["name"]).name: s["digest"]["sha256"] for s in subjects} == expected,
            "subject_mismatch")
    run, attempt = args.run.split(":")
    invocation = statement["predicate"]["runDetails"]["metadata"]["invocationId"]
    require(invocation == f"https://github.com/{REPO}/actions/runs/{run}/attempts/{attempt}",
            "invocation_mismatch")


def verify(args):
    require(hex_id(args.revision, 40) and re.fullmatch(r"[1-9]\d*:[1-9]\d*", args.run)
            and re.fullmatch(r"refs/heads/[\w./-]+", args.ref), "source_identity")
    names = {INDEX, BUNDLE}
    for arch in ARCHES:
        names.update(f"{arch}/{f}" for f in
                     {archive_name(arch), "rebuild.json", "bom.cdx.json", "risk.json"} | OUTPUTS |
                     {"evidence/" + e for e in EVIDENCE})
    files = file_set(args.directory, names)
    provenance(args, files)
    index, sha = load(args.directory / INDEX)
    require(sha == files[INDEX] and index["revision"] == args.revision
            and index["ref"] == args.ref and index["run_attempt"] == args.run
            and index["repository"] == REPO, "index_identity")
    for arch in ARCHES:
        require(index["targets"][arch]["files"] == {
            name.split("/", 1)[1]: value for name, value in files.items()
            if name.startswith(arch + "/")
        }, "file_mismatch")
    regenerated = release(args.directory, args.revision, args.ref, args.run,
                          fresh=args.require_release or args.require_clean)
    require(index == regenerated, "index_mismatch")
    for target, data in index["targets"].items():
        print(target, json.dumps(data["policy"], sort_keys=True))
    eligible = index["status"] == "eligible" and args.ref == MAIN
    print("Provenance verified for", args.revision, args.run)
    print("Dependency policy", index["status"], "source", args.ref)
    if args.require_clean and index["status"] != "eligible":
        print("Dependency clearance denied")
        return 1
    if not eligible:
        print("::warning::Candidate held. Release requires main and a passing dependency policy.")
        if args.require_release:
            return 1
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--ref", default=MAIN)
    parser.add_argument("--run", required=True, help="GitHub run ID:attempt")
    gate = parser.add_mutually_exclusive_group()
    gate.add_argument("--require-release", action="store_true")
    gate.add_argument("--require-clean", action="store_true",
                      help="Require fresh dependency clearance even during branch rehearsals")
    try:
        return verify(parser.parse_args())
    except Failure as exc:
        print("Verification rejected", exc, file=sys.stderr)
    except (ValueError, OSError, LookupError, TypeError, AttributeError,
            subprocess.SubprocessError, RuntimeError) as exc:
        print("Cannot verify", type(exc).__name__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
