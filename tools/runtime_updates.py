"""Query signed Debian indexes separately from the network-free installation."""
import argparse
import hashlib
import json
import re
import subprocess
import sys
from urllib.parse import unquote
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from guard_contract import ROOT, fields, hex_id, require
from inventory import PACKAGES
from release import digest

SUITES = {"trixie", "trixie-security", "trixie-updates"}
TOOLS = "g++ cmake ninja-build libssl-dev libsodium-dev python3 binutils"
VERSION = r"[a-zA-Z0-9.+:~-]+"
BASE = (ROOT / "Dockerfile").read_text().splitlines()[0].removeprefix("ARG BASE=")


def lock_path(arch):
    require(arch in ("arm64", "amd64"), "unknown_architecture")
    return ROOT / "deploy" / (arch + ".lock")


def parse(text, arch):
    indexes, versions, rows = {}, {}, {}
    for line in text.splitlines():
        if "_InRelease" in line:
            match = re.fullmatch(r"([a-f0-9]{64})  /var/lib/apt/lists/deb.debian.org_debian"
                                 r"(?:-security)?_dists_(trixie(?:-security|-updates)?)_InRelease", line)
            require(match and match[2] not in indexes, "apt_index")
            indexes[match[2]] = match[1]
        elif line.startswith("'"):
            match = re.fullmatch(r"'http://deb[.]debian[.]org/((?:debian|debian-security)/pool/"
                                 r"[a-z0-9%+.-]+(?:/[a-z0-9%+.-]+)*/([a-z0-9%+.-]+)_[\w.%+~-]+_"
                                 r"(all|amd64|arm64)[.]deb)' \S+ [1-9]\d* SHA256:([0-9a-f]{64})", line)
            require(match and unquote(match[2]) not in rows and match[3] in ("all", arch)
                    and ".." not in match[1], "apt_package")
            rows[unquote(match[2])] = match[4] + " " + match[1] + "\n"
        elif "|" in line:
            name, version, origin = map(str.strip, line.split("|"))
            require(name in PACKAGES and re.fullmatch(VERSION, version)
                    and origin.endswith(" " + arch + " Packages"), "apt_origin")
            versions.setdefault(name, []).append(version)
    fields(indexes, SUITES)
    fields(versions, PACKAGES)
    require(set(TOOLS.split()) <= rows.keys(), "apt_resolution")
    # madison lists published versions in descending Debian order, excluding dpkg status.
    return indexes, {key: values[0] for key, values in versions.items()}, "".join(sorted(rows.values()))


def observe(arch, output=None):
    lock_path(arch)
    require(re.fullmatch(r"debian:trixie-slim@sha256:[a-f0-9]{64}", BASE), "unlocked_base")
    runtime = " ".join(PACKAGES)
    script = f"""
export LC_ALL=C
test "$(dpkg --print-architecture)" = {arch}
apt-get -o APT::Update::Error-Mode=any -o Acquire::Retries=3 update -qq
sha256sum /var/lib/apt/lists/*InRelease
apt-get -o Acquire::ForceHash=sha256 --print-uris --no-install-recommends -y install {TOOLS} {runtime}
apt-cache madison {runtime}
"""
    text = subprocess.check_output(["docker", "run", "--rm", "--platform", "linux/" + arch,
                                    BASE, "sh", "-ec", script], text=True, timeout=300)
    indexes, packages, lock = parse(text, arch)
    if output:
        with output.open("x") as f:
            f.write(lock)
    return dict(indexes=indexes, packages=packages, checked=int(datetime.now(timezone.utc).timestamp()),
                proposed_lock_sha256=hashlib.sha256(lock.encode()).hexdigest())


def assess(arch, installed, report, scan_time):
    fields(report, ["indexes", "packages", "checked", "proposed_lock_sha256"])
    fields(report["indexes"], SUITES)
    fields(installed, PACKAGES)
    published = report["packages"]
    fields(published, PACKAGES)
    require(all(hex_id(h) for h in report["indexes"].values())
            and hex_id(report["proposed_lock_sha256"])
            and type(report["checked"]) is int and 0 <= scan_time - report["checked"] <= 7200
            and all(re.fullmatch(VERSION, v) for v in published.values()), "apt_observation")
    changes = {p: [installed[p], published[p]] for p in installed if installed[p] != published[p]}
    return {"runtime_drift": changes,
            "lock_drift": digest(lock_path(arch)) != report["proposed_lock_sha256"]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("arch", choices=["amd64", "arm64"])
    parser.add_argument("--propose", type=Path, help="write a new file for review without modifying the lock")
    args = parser.parse_args()
    print(json.dumps(observe(args.arch, args.propose), indent=2))
