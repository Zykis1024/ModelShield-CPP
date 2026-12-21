"""Verify recorded Git objects and the exact three-repository freeze checkout offline."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import candidate_comparison
from guard_contract import fields, hex_id, load, require

MANIFEST = "contracts/qualification-v2.json"
EXTRAS = (".github/workflows/ci.yml", "docs/qualification.md", "tests/qualification.py",
          "tools/qualification.py")
MS, BG, GW = "ModelShield-CPP", "BinaryGuard", "SecureLLM-Infra-Lab"


def git(path, *args, data=b""):
    return subprocess.run(["git", "-C", path, *args], input=data, capture_output=True,
                          check=True, timeout=90, env={**os.environ, "GIT_NO_REPLACE_OBJECTS": "1",
                                                      "GIT_NO_LAZY_FETCH": "1"}).stdout


def snapshot(path, revision):
    require(hex_id(revision, 40), "invalid_revision")
    tree = git(path, "rev-parse", revision + "^{tree}").strip().decode()
    records = git(path, "ls-tree", "--full-tree", "-rlz", revision).split(b"\0")
    files = []
    for record in records[:-1]:
        meta, name = record.split(b"\t", 1)
        mode, kind, oid, size = meta.split()
        require(kind == b"blob" and mode in (b"100644", b"100755"), "non_regular_file")
        files.append((name, mode, oid, int(size)))
    require(0 < len(files) <= 5000 and sum(f[3] for f in files) <= 64 << 20, "tree_budget")
    raw = git(path, "cat-file", "--batch", data=b"".join(f[2]+b"\n" for f in files))
    start = 0
    digest = hashlib.sha256(b"qualification/source/v1\0")
    for name, mode, oid, size in files:
        header = oid + b" blob " + str(size).encode() + b"\n"
        require(raw.startswith(header, start), "blob_header")
        start += len(header)
        end = start + size
        require(raw[end:end+1] == b"\n", "blob_size")
        digest.update(mode + len(name).to_bytes(4, "big") + name + size.to_bytes(8, "big"))
        digest.update(raw[start:end])
        start = end + 1
    require(start == len(raw), "extra_blob")
    return dict(revision=revision, tree=tree, files=len(files), sha256=digest.hexdigest())


def supplements(root):
    for name in (*EXTRAS, MANIFEST):
        require(git(root, "ls-files", "--stage", "--", name).startswith(b"100644 "), "mode_drift")
    return {name: hashlib.sha256(git(root, "show", ":" + name)).hexdigest() for name in EXTRAS}


def verify(gateway, binaryguard):
    manifest, pin = load(ROOT / MANIFEST)
    fields(manifest, ("schema", "sources", "supplements", "published_binaryguard"))
    require(manifest["schema"] == "modelshield/qualification/v2", "schema")
    pins = load(ROOT / "contracts/joint.json")[0]
    sources = manifest["sources"]
    fields(sources, (MS, BG, GW))
    require(sources[BG]["revision"] == candidate_comparison.SOURCE and
            sources[GW]["revision"] == pins["gateway_revision"] ==
            load(ROOT / "contracts/supply.json")[0]["gateway_revision"] and
            manifest["published_binaryguard"] == pins["binaryguard_revision"], "pin_drift")
    # Bind the source base to the direct parent, not an arbitrary older tree.
    require(git(ROOT, "rev-parse", "HEAD^").decode().strip() == sources[MS]["revision"],
            "wrong_freeze_parent")
    for name, path in ((MS, ROOT), (BG, binaryguard), (GW, gateway)):
        rev = sources[name]["revision"]
        actual = snapshot(path, rev)
        require(sources[name] == actual and type(sources[name]["files"]) is int, "source_drift")
        git(path, "diff", "--quiet", "--no-ext-diff", "--ignore-submodules=none")
        if name != MS:
            require(git(path, "rev-parse", "HEAD").decode().strip() == rev, "wrong_checkout")
            git(path, "diff", "--cached", "--quiet", "--no-ext-diff", rev)
        else:
            changed = git(path, "diff", "--cached", "--no-renames", "--name-only", "-z", rev)
            require(set(changed.decode().split("\0")[:-1]) == {MANIFEST, *EXTRAS} and
                    supplements(path) == manifest["supplements"], "freeze_drift")
    return dict(manifest_sha256=pin, verified_sources=3)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("gateway", type=Path)
    parser.add_argument("binaryguard", type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.gateway, args.binaryguard), sort_keys=True))
