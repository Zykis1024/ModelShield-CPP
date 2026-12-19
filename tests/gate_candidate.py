"""Run the gate as a subprocess against a private copy of a tested Linux bundle."""

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))
from guard_contract import configuration
from release import checksums


def test(source, work):
    dist = work / "dist"
    shutil.copytree(source, dist)
    output = work / "gate"
    manifest = dist / "artifacts.json"
    original = manifest.read_bytes()
    revision = json.loads(original)["revision"]

    def reject(reason, mode="candidate", rev=revision):
        result = subprocess.run(
            [
                sys.executable,
                "-I",
                TOOLS / "release_gate.py",
                mode,
                "--dist",
                dist,
                "--revision",
                rev,
                "--out",
                output,
            ],
            capture_output=True,
            timeout=60,
        )
        if (
            result.returncode != 2
            or output.exists()
            or result.stdout
            or json.loads(result.stderr) != {"error": reason, "audited_release": False}
        ):
            raise AssertionError((reason, result.returncode, result.stderr[:256]))

    reject("wrong_revision", rev="0" * 40)
    reject(
        "binaryguard_unpinned" if configuration()[1]["binaryguard"] is None else "tool_digest",
        "audit",
    )
    for field, value, reason in (
        ("build_id", "0" * 40, "elf_metadata_mismatch"),
        ("needed", ["libc.so.6"], "elf_metadata_mismatch"),
        ("needed", ["unapproved.so"], "unexpected_dependency"),
    ):
        data = json.loads(original)
        data["artifacts"][0][field] = value
        manifest.write_text(json.dumps(data))
        (dist / "SHA256SUMS").write_text(checksums(dist))
        reject(reason)
    print("Five candidate refusal tests passed", revision)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        test(Path(sys.argv[1]), Path(tmp))
