"""Deterministic CycloneDX inventory for a frozen delivery and its paired gateway."""

import json
import re
import subprocess
import sys
import tarfile
from pathlib import Path
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))
from guard_contract import ROOT, load, require
from release import digest, sha

POLICY = ROOT / "contracts/supply.json"
PACKAGES = load(ROOT / "deploy/runtime.json")[0]
SOURCE = {name: spec["source"] for name, spec in PACKAGES.items()}


def library_owners(runtime, arch):
    loaders = load(ROOT / "contracts/binaryguard/v1/policy.json")[0]["loaders"]
    owners = {name.format(loader=loaders[arch]): pkg for pkg, spec in PACKAGES.items()
              for name in spec["libraries"]}
    paths = [r["path"] for r in runtime if r["path"].startswith(("lib/", "lib64/"))]
    require(len(paths) == len(owners) and {Path(p).name for p in paths} == set(owners),
            "runtime_package_coverage")
    return {p: owners[Path(p).name] for p in paths}


def inventory_check(gateway, image):
    config, _ = load(POLICY)
    require(config["gateway_revision"] == load(ROOT / "contracts/joint.json")[0]["gateway_revision"]
            and digest(gateway / "uv.lock") == config["gateway_lock"]
            and digest(gateway / "docs/release/python-packages.csv") == config["gateway_licenses"],
            "gateway_lock")
    code = ("import importlib.metadata as m,json;"
            "print(json.dumps([[d.name,d.version] for d in m.distributions()]))")
    installed = json.loads(subprocess.check_output([
        "docker", "run", "--rm", "--network=none", "--read-only", "--cap-drop=ALL",
        "--security-opt=no-new-privileges", image, "python", "-I", "-c", code,
    ], timeout=45))
    actual = sorted((re.sub(r"[-_.]+", "-", k.lower()), v) for k, v in installed)
    require(actual == sorted((k, v[0]) for k, v in config["python"].items()), "gateway_packages")
    vendors = {}
    with tarfile.open(ROOT / "build/downloads/llama.tar.gz", "r|gz") as upstream:
        for member in upstream:
            path = member.name.partition("/")[2]
            if path in config["vendored"]:
                vendors[path] = sha(upstream.extractfile(member))
    require(vendors == config["vendored"], "vendor_drift")


def hashes(value):
    return [{"alg": "SHA-256", "content": value}]


def bom(dist, decision):
    config, _ = load(POLICY)
    manifest, fingerprint = load(dist / "artifacts.json")
    arch = decision["architecture"]
    require(arch == manifest["architecture"] and decision["manifest_sha256"] == fingerprint
            and manifest["revision"] == decision["revision"]
            and config["gateway_revision"] == decision["gateway_revision"]
            and set(manifest["packages"]) == set(PACKAGES), "inventory_drift")
    environment = [
        {"name": "modelshield:" + key, "value": manifest[key]}
        for key in ("compiler", "base", "cmake")
    ]
    environment.extend({"name": "modelshield:flag:" + key, "value": value}
                       for key, value in sorted(manifest["flags"].items()))
    components = []

    def component(name, version, license_name, purl, group, checksum=None):
        item = {"type": "library", "bom-ref": purl, "name": name, "version": version,
                "purl": purl, "licenses": [{"license": {"name": license_name}}],
                "properties": [{"name": "modelshield:scope", "value": group}]}
        if checksum:
            item["hashes"] = hashes(checksum)
        components.append(item)

    owners = library_owners(manifest["runtime"], arch)
    runtime_purls = {}
    for name, version in sorted(manifest["packages"].items()):
        license_path = dist / "licenses" / (name + ".txt")
        require(license_path.is_file(), "missing_notice")
        purl = f"pkg:deb/debian/{quote(name)}@{quote(version)}?arch={arch}&distro=debian-13"
        runtime_purls[name] = purl
        component(name, version, PACKAGES[name]["license"], purl, "runtime")
        components[-1]["properties"].append({"name": "modelshield:notice-sha256",
                                             "value": digest(license_path)})
    # Debian advisories are frequently indexed by source rather than binary name.
    for source in sorted(set(SOURCE.values())):
        versions = {v for k, v in manifest["packages"].items() if SOURCE[k] == source}
        require(len(versions) == 1, "source_version")
        version = versions.pop()
        component(source, version, "See Debian binary notices",
                  f"pkg:deb/debian/{source}@{quote(version)}?arch=source&distro=debian-13",
                  "debian-source")
    cpp = manifest["llama_cpp"]
    component("llama.cpp", cpp["revision"], "MIT",
              "pkg:github/ggml-org/llama.cpp@" + cpp["revision"], "statically-linked", cpp["sha256"])
    component("cpp-httplib", "0.70.0", "MIT", "pkg:github/yhirose/cpp-httplib@0.70.0",
              "vendored", config["vendored"]["vendor/cpp-httplib/httplib.h"])
    component("json", "3.12.0", "MIT", "pkg:github/nlohmann/json@3.12.0",
              "vendored", config["vendored"]["vendor/nlohmann/json.hpp"])
    for name, (version, license_name) in sorted(config["python"].items()):
        component(name, version, license_name, f"pkg:pypi/{name}@{version}", "gateway-only")
    files = {row["path"]: row["sha256"] for row in manifest["runtime"] + manifest["artifacts"]}
    for path, checksum in sorted(files.items()):
        components.append({"type": "file", "name": path, "bom-ref": "file:" + path,
                           "hashes": hashes(checksum)})
        if path in owners:
            components[-1]["properties"] = [{"name": "modelshield:owner",
                                              "value": runtime_purls[owners[path]]}]
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"component": {
            "type": "application", "name": "ModelShield-CPP", "version": manifest["version"],
            "licenses": [{"license": {"name": "Apache-2.0"}}],
            "hashes": hashes(decision["archive_sha256"]),
            "properties": environment + [{"name": "modelshield:" + key, "value": decision[key]} for key in
                           ("architecture", "revision", "runtime_sha256", "gateway_revision",
                            "gateway_image", "binaryguard_revision", "model_sha256")],
        }},
        "components": components,
    }


if __name__ == "__main__":
    inventory_check(Path(sys.argv[1]), sys.argv[2])
