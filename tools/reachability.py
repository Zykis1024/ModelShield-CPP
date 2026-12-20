"""Reconcile the pinned BinaryGuard roots, the image closure and loader observations."""

import json
import tarfile
import tempfile
from collections import deque
from pathlib import Path

import elf_facts
from guard_contract import ROOT, fields, hex_id, load, require
from inventory import library_owners
from release import CLI, SERVER

SIGNALS = {"catalog": "CVE-2026-146837", "wide_conversion": "CVE-2026-146838",
           "aligned_new": "CVE-2026-95619"}
BASELINE = ROOT / "contracts/footprint.json"


def native_recheck(dist):
    """Re-read stripped ELF bytes from the verified layer on each native audit runner."""
    expected = load(dist / "build-evidence.json")[0]["elf"]
    actual = {CLI: elf_facts.inspect(dist / CLI)}
    with tempfile.TemporaryDirectory() as work, tarfile.open(dist / "runtime.tar") as outer:
        entry, = json.load(outer.extractfile("manifest.json"))
        layer, = entry["Layers"]
        scratch = Path(work) / "object"
        with tarfile.open(fileobj=outer.extractfile(layer), mode="r|*") as inner:
            for member in inner:
                if member.isdir() or member.name.startswith("licenses/"):
                    continue
                require(member.isfile() and member.name not in actual and 0 < member.size <= 64 << 20,
                        "invalid_runtime_object")
                scratch.write_bytes(inner.extractfile(member).read())
                actual[member.name] = elf_facts.inspect(scratch)
    require(actual == expected, "changed_elf_evidence")


def closure(elf, root, loader):
    """Breadth-first traversal with a deterministic shortest witness per file."""
    libs = {Path(p).name: p for p in elf if p not in (CLI, SERVER)}
    require(len(libs) == len(elf) - 2 and libs.get(Path(loader).name) == loader,
            "ambiguous_library")
    paths = {root: [root]}
    queue = deque([root])
    edges = []
    while queue:
        path = queue.popleft()
        info = elf[path]
        require(info["soname"] == (None if path == root else Path(path).name), "wrong_soname")
        names = info["needed"]
        require(names == sorted(set(names)) and all(n in libs for n in names), "unresolved_dependency")
        children = [(libs[n], "needed") for n in names]
        if path == root:
            require(info["interpreter"] == "/" + loader, "wrong_loader")
            children.append((loader, "interpreter"))
        for child, kind in children:
            edges.append({"from": path, "to": child, "kind": kind})
            if child not in paths:
                paths[child] = paths[path] + [child]
                queue.append(child)
    direct = sorted(libs[n] for n in elf[root]["needed"])
    return {"direct": direct, "transitive": sorted(set(paths) - set(direct) - {root, loader}),
            "interpreter": loader, "edges": edges, "paths": paths}


def snapshots(cases, libraries):
    fields(cases, ["valid", "bad_signature", "wrong_pin", "key_permissions"])
    result = {}
    for name, case in cases.items():
        points = ["startup", "loaded", "generated"] if name == "valid" else ["startup", "failed"]
        expected = [{"event": "library_snapshot", "point": point, "files": sorted(libraries)}
                    for point in points]
        require(case["snapshots"] == expected, "loader_inventory_drift")
        result[name] = {e["point"]: e["files"] for e in case["snapshots"]}
    return result


def cpu_profile(arch, flags):
    expected = {"amd64": "ON", "arm64": "OFF"}[arch]
    require(flags.get("GGML_NATIVE") == "OFF" and
            all(flags.get("GGML_" + key) == expected
                for key in ("SSE42", "F16C", "FMA", "BMI2", "AVX", "AVX2")), "cpu_profile")


def analyze(dist, binaryguard=None):
    manifest, manifest_sha = load(dist / "artifacts.json")
    evidence, build_sha = load(dist / "build-evidence.json")
    acceptance, smoke_sha = load(dist / "acceptance.json")
    arch = manifest["architecture"]
    owners = library_owners(manifest["runtime"], arch)
    loader, = [p for p in owners if Path(p).name.startswith("ld-linux-")]
    elf = evidence["elf"]
    fields(evidence, "schema revision architecture compile elf toolchain".split())
    require(evidence["schema"] == 2 and evidence["architecture"] == arch
            and evidence["revision"] == manifest["revision"], "build_identity")
    fields(elf, set(owners) | {SERVER, CLI})
    flags = manifest["flags"]
    cpu_profile(arch, flags)
    require(all({"-ffunction-sections", "-fdata-sections"} <= set(flags[k].split())
                for k in ("CMAKE_C_FLAGS_RELEASE", "CMAKE_CXX_FLAGS_RELEASE"))
            and "--gc-sections" in flags["CMAKE_EXE_LINKER_FLAGS"].replace(",", " ").split(),
            "section_policy")
    compile_log = evidence["compile"]
    fields(compile_log, "objects edges pbds_objects sha256 archives".split())
    links = compile_log["archives"]
    fields(links, ["modelshield-cli", "modelshield-server"])
    require("libllama.a" in links["modelshield-server"] and
            "libllama.a" not in links["modelshield-cli"] and
            all("libmodelshield_core.a" in libs for libs in links.values()), "link_scope")
    require(all(type(compile_log[k]) is int for k in ("objects", "edges", "pbds_objects"))
            and 0 <= compile_log["pbds_objects"] <= compile_log["objects"]
            and 0 < compile_log["objects"] <= compile_log["edges"] and hex_id(compile_log["sha256"]),
            "compile_coverage")
    rows = {r["path"]: r for r in manifest["runtime"] + manifest["artifacts"]}
    for path, info in elf.items():
        fields(info, "sha256 needed soname interpreter signals".split())
        fields(info["signals"], SIGNALS)
        require(info["sha256"] == rows[path]["sha256"]
                and all(type(v) is bool for v in info["signals"].values()), "elf_identity")
        if path in (CLI, SERVER):
            require(info["needed"] == rows[path]["needed"], "root_dependencies")
    graphs = {root: closure(elf, root, loader) for root in (SERVER, CLI)}
    require(set(graphs[SERVER]["paths"]) == set(owners) | {SERVER}, "unused_runtime_library")
    seen = snapshots(acceptance["cases"], owners)
    baseline, baseline_sha = load(BASELINE)
    previous = baseline["targets"][arch]
    sizes = {"server_bytes": rows[SERVER]["bytes"], "cli_bytes": rows[CLI]["bytes"],
             "runtime_bytes": sum(r["bytes"] for r in manifest["runtime"])}
    metrics = {k: {"before": previous[k], "after": v, "saved": previous[k] - v}
               for k, v in sizes.items()}
    signals = {}
    for feature, cve in SIGNALS.items():
        sources = sorted(p for p in elf if elf[p]["signals"][feature])
        signals[cve] = {"feature": feature, "importers": sources,
                        "server_paths": [graphs[SERVER]["paths"][p] for p in sources if p != CLI]}
    signals["CVE-2026-102010"] = {"feature": "pbds_headers", "objects": compile_log["pbds_objects"]}
    result = {"schema": 1, "architecture": arch, "revision": manifest["revision"],
              "manifest_sha256": manifest_sha, "build_sha256": build_sha, "smoke_sha256": smoke_sha,
              "baseline_sha256": baseline_sha, "baseline_revision": baseline["revision"],
              "sizes": metrics, "owners": owners, "compile": compile_log, "graphs": graphs,
              "snapshots": seen, "signals": signals}
    if binaryguard is not None:
        # Called only after joint_gate.proof validates both full BinaryGuard v1 reports.
        report, report_sha = load(binaryguard)
        require(report["manifest_sha256"] == manifest_sha and report["decision"] == "pass"
                and len(report["artifacts"]) == 2 and
                {r["path"]: r["sha256"] for r in report["artifacts"]
                 if r["rules"]["elf.dependencies"] == "pass"} ==
                {p: elf[p]["sha256"] for p in (SERVER, CLI)}, "binaryguard_roots")
        result["binaryguard_report_sha256"] = report_sha
    return result


def dependencies(report):
    """Only the scratch server has a concrete, shipped loader namespace."""
    graph = report["graphs"][SERVER]
    outgoing = {p: set() for p in graph["paths"]}
    for edge in graph["edges"]:
        outgoing[edge["from"]].add("file:" + edge["to"])
    return [{"ref": "file:" + p, "dependsOn": sorted(outgoing[p])} for p in sorted(outgoing)]


def annotate(reports, graph):
    """Attach context without authorizing a change to the reviewed VEX status."""
    reports["reachability.json"] = graph
    for row in reports["openvex.json"]["statements"]:
        finding = graph["signals"].get(row["vulnerability"]["name"])
        if not finding:
            continue
        if "objects" in finding:
            observation = f"{finding['objects']} object dependency records reference PBDS headers."
        else:
            names = ", ".join(finding["importers"]) or "none observed"
            observation = f"Dynamic imports for {finding['feature']} in {names}."
        row["status_notes"] += " " + observation + " See reachability.json for scope and paths."
