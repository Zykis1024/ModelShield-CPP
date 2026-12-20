"""Build-time only. Inventory the final, stripped Linux programs and runtime files."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import elf_facts

OUT = Path("out")
UPSTREAM = OUT / "_deps/llama_cpp-src"
DIST = Path("/dist")
ROOTFS = Path("/rootfs")


def run(*cmd):
    return subprocess.check_output(cmd, text=True).strip()


def copy(source, target):
    target.parent.mkdir(exist_ok=True, parents=True)
    shutil.copy(source, target)


def metadata(path, root):
    return dict(path=path.relative_to(root).as_posix(), bytes=path.stat().st_size,
                sha256=hashlib.sha256(path.read_bytes()).hexdigest())


def program(name, role, common):
    binary = DIST / "bin" / name
    copy(OUT / name, binary)
    run("strip", "--strip-unneeded", binary)
    notes = run("readelf", "-n", binary)
    build_id = re.search(r"Build ID: ([a-f0-9]+)", notes).group(1)
    dynamic = run("readelf", "-dW", binary)
    headers = run("readelf", "-lW", binary)
    if not ("DYN" in run("readelf", "-h", binary) and "GNU_RELRO" in headers
            and "BIND_NOW" in dynamic and re.search(r"GNU_STACK\s+.*\sRW\s", headers)
            and "RPATH" not in dynamic and "RUNPATH" not in dynamic):
        raise ValueError(f"unexpected ELF release flags for {name}")
    return dict(**metadata(binary, DIST), **common, role=role, build_id=build_id,
                needed=sorted(re.findall(r"Shared library: \[(.*?)\]", dynamic)))


def rootfs():
    server = DIST / "bin/modelshield-server"
    copy(server, ROOTFS / "bin/modelshield-server")
    # Only inspect the program we just built. Preserve the loader's exact paths.
    linked = run("ldd", server)
    if "not found" in linked:
        raise ValueError("missing runtime dependency")
    libs = set(re.findall(r"(/[^\s]+)\s+\(0x", linked))
    if not libs:
        raise ValueError("no runtime detected")
    packages = json.loads(Path("deploy/runtime.json").read_text())
    loader = {"arm64": "ld-linux-aarch64.so.1", "amd64": "ld-linux-x86-64.so.2"}[
        run("dpkg", "--print-architecture")]
    expected = {lib.format(loader=loader): pkg for pkg, spec in packages.items()
                for lib in spec["libraries"]}
    if len(libs) != len(expected) or {Path(path).name for path in libs} != set(expected):
        raise ValueError("runtime library inventory drift")
    for path in libs:
        real = Path(path).resolve(strict=True)
        owner = run("dpkg-query", "-S", str(real))
        if len(owner.splitlines()) != 1 or owner.split(":")[0] != expected[Path(path).name]:
            raise ValueError("unreviewed library owner")
        copy(path, ROOTFS / path.lstrip("/"))
    licenses = DIST / "licenses"
    copy(Path("LICENSE"), licenses / "ModelShield-CPP.txt")
    copy(Path("THIRD_PARTY.md"), licenses / "third-party.txt")
    copy(UPSTREAM / "LICENSE", licenses / "llama.cpp.txt")
    copy(UPSTREAM / "vendor/cpp-httplib/LICENSE", licenses / "cpp-httplib.txt")
    mit = (UPSTREAM / "LICENSE").read_text()
    credit = "Copyright (c) 2013 - 2025 Niels Lohmann <https://nlohmann.me>"
    (licenses / "nlohmann-json.txt").write_text(re.sub(r"Copyright .*", credit, mit, count=1))
    for pkg in packages:
        copy(Path("/usr/share/doc") / pkg / "copyright", licenses / (pkg + ".txt"))
    for name in ("GPL-3", "GPL-2", "LGPL-2.1", "Apache-2.0"):
        copy(Path("/usr/share/common-licenses") / name, licenses / (name + ".txt"))
    shutil.copytree(licenses, ROOTFS / "licenses")
    versions = {p: run("dpkg-query", "-W", "-f=${Version}", p) for p in packages}
    sources = {name: pkg["source"] for name, pkg in packages.items()}
    for name, version in versions.items():
        source = run("dpkg-query", "-W", "-f=${source:Package} ${source:Version}", name)
        if source != f"{sources[name]} {version}":
            raise ValueError("unexpected Debian source identity")
    return versions


def main(revision, version, base):
    if not re.fullmatch("[a-f0-9]{40}", revision) or not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ValueError("supply REVISION and VERSION via tools/release.py")
    common = dict(platform="linux", architecture=run("dpkg", "--print-architecture"),
                  revision=revision, version=version)
    programs = [program("modelshield-cli", "publisher", common),
                program("modelshield-server", "inference", common)]
    if run(DIST / "bin/modelshield-cli", "version") != "ModelShield " + version:
        raise ValueError("version mismatch")
    packages = rootfs()
    paths = [p for p in sorted(ROOTFS.rglob("*")) if p.is_file()
             and not p.is_relative_to(ROOTFS / "licenses")]
    facts = {p.relative_to(ROOTFS).as_posix(): elf_facts.inspect(p) for p in paths}
    facts["bin/modelshield-cli"] = elf_facts.inspect(DIST / "bin/modelshield-cli")
    lock = Path("/locked") / (common["architecture"] + ".lock")
    installed = run("dpkg-query", "-W", "-f=${binary:Package}=${Version}\\n")
    toolchain = dict(lock_sha256=hashlib.sha256(lock.read_bytes()).hexdigest(),
                     installed_sha256=hashlib.sha256(installed.encode()).hexdigest(),
                     epoch=int(os.environ["SOURCE_DATE_EPOCH"]),
                     ninja=run("ninja", "--version"), linker=run("ld", "--version").splitlines()[0])
    evidence = dict(schema=2, toolchain=toolchain, revision=revision, architecture=common["architecture"],
                    compile=elf_facts.compile_inventory(OUT), elf=facts)
    (DIST / "build-evidence.json").write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n")
    cache = dict(re.findall(r"^(CMAKE_\w+_FLAGS_RELEASE|CMAKE_EXE_LINKER_FLAGS|GGML_(?:NATIVE|AVX2?|BMI2|SSE42|F16C|FMA)):\w+=(.*)$",
                            (OUT / "CMakeCache.txt").read_text(), re.M))
    result = dict(schema=1, **common, binaryguard="pending", artifacts=programs,
                  runtime=[metadata(p, ROOTFS) for p in sorted(ROOTFS.rglob("*")) if p.is_file()],
                  base=base, packages=packages, compiler=run("g++", "--version").splitlines()[0],
                  cmake=run("cmake", "--version").splitlines()[0], flags=cache,
                  llama_cpp=json.loads(Path("inference/lock.json").read_text())["llama_cpp"])
    (DIST / "artifacts.json").write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main(*sys.argv[1:])
