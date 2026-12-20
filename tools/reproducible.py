"""Compare a fresh native rebuild to the exact audited archive, without running it."""
import argparse
import hashlib
import json
import re
import struct
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import reachability
import runtime_updates
import runtime_policy
from guard_contract import ROOT, fields, hex_id, load, require
from release import CLI, SERVER, digest, sha, verify

BASELINE = ROOT / "contracts/rebuild-baseline.json"


def fingerprint(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def build_id(data):
    """Read the GNU note directly from a little-endian ELF64 program header table."""
    require(len(data) >= 64 and data[:6] == b"\x7fELF\x02\x01", "elf_header")
    table, = struct.unpack_from("<Q", data, 32)
    size, count = struct.unpack_from("<HH", data, 54)
    require(size == 56 and 0 < count <= 128 and table + size * count <= len(data), "elf_table")
    ids = []
    for offset in range(table, table + size * count, size):
        kind, start, length = struct.unpack_from("<I4xQ16xQ", data, offset)
        if kind != 4:  # PT_NOTE
            continue
        end = start + length
        require(end <= len(data) and length <= 65536, "elf_notes")
        while start < end:
            require(start + 12 <= end, "note_header")
            namesz, descsz, tag = struct.unpack_from("<III", data, start)
            start += 12
            desc = start + ((namesz + 3) & ~3)
            nxt = desc + ((descsz + 3) & ~3)
            require(nxt <= end, "note_bounds")
            if tag == 3 and data[start:start + namesz] == b"GNU\0":
                ids.append(data[desc:desc + descsz].hex())
            start = nxt
    require(len(ids) == 1 and hex_id(ids[0], 40), "build_id")
    return ids[0]


def tree(archive):
    # Keep ownership and permissions. Exclude exporter timestamps, layer order and transport.
    files = {}
    with tarfile.open(archive) as saved:
        entry, = json.load(saved.extractfile("manifest.json"))
        layer, = entry["Layers"]
        with tarfile.open(fileobj=saved.extractfile(layer), mode="r|*") as fs:
            for row in fs:
                if row.isdir():
                    continue
                require(row.isfile() and row.name not in files, "runtime_entry")
                files[row.name] = dict(sha256=sha(fs.extractfile(row)), bytes=row.size,
                                       uid=row.uid, gid=row.gid, mode=row.mode)
    return files


def measure(dist, revision, arch):
    image = verify(dist, revision)
    require(image["tested"] is True and image["architecture"] == arch, "untested_rebuild")
    manifest, manifest_sha = load(dist / "artifacts.json")
    acceptance = load(dist / "acceptance.json")[0]
    runtime_policy.candidate(dist, acceptance)
    build, build_sha = load(dist / "build-evidence.json")
    tools = build["toolchain"]
    fields(tools, "lock_sha256 installed_sha256 epoch ninja linker".split())
    require(tools["lock_sha256"] == digest(runtime_updates.lock_path(arch))
            and hex_id(tools["installed_sha256"]) and tools["epoch"] == 1797724800
            and manifest["base"] == runtime_updates.BASE, "build_environment")
    graph = reachability.analyze(dist)
    programs = {}
    for row in manifest["artifacts"]:
        path = row["path"]
        require(build_id((dist / path).read_bytes()) == row["build_id"], "build_id_mismatch")
        programs[path] = {k: row[k] for k in ("build_id", "sha256", "bytes")}
    model = load(ROOT / "inference/lock.json")[0]["model"]["sha256"]
    require(acceptance["model_sha256"] == model, "rebuild_model")
    files = tree(dist / "runtime.tar")
    return dict(revision=revision, architecture=arch, programs=programs, files=files,
                tree_sha256=fingerprint(files), toolchain=tools, packages=manifest["packages"],
                model_sha256=model, graph_sha256=fingerprint(graph["graphs"]),
                compose_sha256=digest(dist / "compose.yaml"), manifest_sha256=manifest_sha,
                evidence_sha256=build_sha, cases_sha256=fingerprint(acceptance["cases"]),
                inference_sha256=acceptance["cases"]["valid"]["result"])


def compare(primary, receipt, attempt):
    fields(receipt, ["schema", "run_attempt", "job", "measurement", "apt"])
    require(receipt["schema"] == 1 and receipt["job"] == "rebuild"
            and receipt["run_attempt"] == attempt, "wrong_rebuild")
    other = receipt["measurement"]
    fields(other, primary)
    for key in ("revision", "architecture", "toolchain", "programs", "files", "inference_sha256"):
        require(primary[key] == other[key], "rebuild_mismatch_" + key)
    require(primary == other, "rebuild_evidence_mismatch")


def snapshot(measurement, scan):
    return dict(packages=measurement["packages"], graph_sha256=measurement["graph_sha256"],
                inference_sha256=measurement["inference_sha256"],
                runtime_bytes=sum(f["bytes"] for f in measurement["files"].values()),
                programs=measurement["programs"], database=scan["database"],
                high=sorted({f["id"] for f in scan["findings"]
                             if f["severity"] in ("High", "Critical", "Unknown") or f["exploited"]}))


def regression(current, old):
    return dict(packages_changed=sorted(p for p in set(old["packages"]) | set(current["packages"])
                                         if old["packages"].get(p) != current["packages"].get(p)),
                graph_equal=current["graph_sha256"] == old["graph_sha256"],
                inference_equal=current["inference_sha256"] == old["inference_sha256"],
                runtime_delta=current["runtime_bytes"] - old["runtime_bytes"],
                program_delta={p: current["programs"][p]["bytes"] - old["programs"][p]["bytes"]
                               for p in (CLI, SERVER)},
                database_equal=current["database"] == old["database"],
                added=sorted(set(current["high"]) - set(old["high"])),
                no_longer_seen=sorted(set(old["high"]) - set(current["high"])))


def evaluate(measurement, receipt, scan, timestamp, attempt):
    compare(measurement, receipt, attempt)
    arch = measurement["architecture"]
    updates = runtime_updates.assess(arch, measurement["packages"], receipt["apt"], timestamp)
    baseline, baseline_sha = load(BASELINE)
    diff = regression(snapshot(measurement, scan), baseline["targets"][arch])
    return dict(schema=1, run_attempt=attempt, architecture=arch, revision=measurement["revision"],
                baseline_sha256=baseline_sha, measurement_sha256=fingerprint(measurement),
                updates=updates, regression=diff, reproducible=True)


def gate(policy, result):
    updates = result["updates"]
    policy.update(updates, reproducible=result["reproducible"])
    if (not result["reproducible"] or updates["lock_drift"] or updates["runtime_drift"]
            or not result["regression"]["inference_equal"]):
        policy["status"] = "blocked"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dist", type=Path)
    parser.add_argument("--arch", choices=["amd64", "arm64"], required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--run", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    require(hex_id(args.revision, 40) and re.fullmatch(r"[1-9]\d*:[1-9]\d*", args.run), "identity")
    data = measure(args.dist, args.revision, args.arch)
    result = dict(schema=1, job="rebuild", run_attempt=args.run, measurement=data,
                  apt=runtime_updates.observe(args.arch))
    with args.output.open("x") as out:
        print(json.dumps(result, sort_keys=True, indent=2), file=out)
    print(args.arch, data["programs"], data["tree_sha256"])
