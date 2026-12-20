"""Linux producer and audit-side reader for the project's own staged ELF files."""

import hashlib
import re
import subprocess
from pathlib import Path


def inspect(path):
    def read(*args):
        return subprocess.check_output(
            ["readelf", "-W", *args, path], text=True, encoding="utf-8", errors="replace",
            env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"}, timeout=15,
        )

    dynamic = read("-d")
    headers = read("-l")
    if "(RPATH)" in dynamic or "(RUNPATH)" in dynamic:
        raise ValueError("unsupported runtime resolution")
    needed = re.findall(r"\(NEEDED\).*?Shared library: \[([^\]]+)\]", dynamic)
    sonames = re.findall(r"\(SONAME\).*?Library soname: \[([^\]]+)\]", dynamic)
    interp = re.findall(r"Requesting program interpreter: ([^\]]+)\]", headers)
    if (len(needed) != dynamic.count("(NEEDED)") or len(needed) != len(set(needed))
            or len(sonames) > 1 or len(interp) > 1):
        raise ValueError("ambiguous dynamic metadata")
    imports = {line.split()[7].split("@")[0] for line in read("--dyn-syms").splitlines()
               if len(line.split()) >= 8 and line.split()[6] == "UND"}
    return {
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "needed": sorted(needed), "soname": next(iter(sonames), None),
        "interpreter": next(iter(interp), None),
        "signals": {
            "catalog": "catopen" in imports,
            "wide_conversion": bool({"wcrtomb", "wcsrtombs", "__wcrtomb_chk",
                                      "__wcsrtombs_chk"} & imports),
            "aligned_new": any(n.startswith(("_ZnwmSt11align_val_t", "_ZnamSt11align_val_t"))
                               for n in imports),
        },
    }


def compile_inventory(out):
    text = subprocess.check_output(["ninja", "-C", out, "-t", "deps"], text=True, timeout=30)
    return parse_deps(text)


def parse_deps(text):
    objects = {}
    links = {}
    for block in text.strip().split("\n\n"):
        lines = block.splitlines()
        match = re.fullmatch(r"(.+): #deps (\d+), deps mtime \d+ \(VALID\)", lines[0])
        if not match or int(match[2]) != len(lines) - 1 or match[1] in objects:
            raise ValueError("invalid Ninja dependency log")
        target = match[1]
        inputs = sorted(line.strip() for line in lines[1:])
        if not inputs or not all(inputs):
            raise ValueError("missing Ninja inputs")
        if target in ("modelshield-cli", "modelshield-server") and target not in links:
            links[target] = inputs
        elif target.endswith(".o"):
            objects[target] = inputs
        else:
            raise ValueError("unexpected Ninja target")
    if len(links) != 2:
        raise ValueError("incomplete link records")
    if not all(any(target in obj for obj in objects) for target in
               ("modelshield-cli.dir", "modelshield-server.dir", "llama.dir", "ggml")):
        raise ValueError("missing build target coverage")
    # Hash normalized object-to-header edges. Do not export build paths or timestamps.
    graph = hashlib.sha256()
    pbds = 0
    for obj, paths in sorted(objects.items()):
        for header in paths:
            graph.update(f"{obj}\0{header}\0".encode())
        pbds += any("/ext/pb_ds/" in name for name in paths)
    archives = {}
    for target, paths in sorted(links.items()):
        archives[target] = sorted(Path(p).name for p in paths if p.endswith(".a"))
        for item in paths:
            graph.update(f"{target}\0{item}\0".encode())
    return {"archives": archives, "objects": len(objects), "edges": sum(map(len, objects.values())),
            "pbds_objects": pbds, "sha256": graph.hexdigest()}
