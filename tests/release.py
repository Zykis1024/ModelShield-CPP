"""Negative tests against a private copy of the final bundle, no Docker required."""
import json
from pathlib import Path
import shutil
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from release import SERVER, checksums, verify


def reject(path, message):
    try:
        verify(path)
    except ValueError as error:
        if message in str(error):
            return
        raise
    raise AssertionError(f"accepted modified release: {message}")


def test(src, path):
    shutil.copytree(src, path)
    release = verify(path)
    binary = path / SERVER
    with binary.open("ab") as stream:
        stream.write(b"!")
    reject(path, "checksum")
    (path / "SHA256SUMS").write_text(checksums(path))
    reject(path, "program metadata")
    shutil.copy2(src / SERVER, binary)
    shutil.copy2(src / "SHA256SUMS", path / "SHA256SUMS")
    stray = path / "extra"
    stray.symlink_to(binary)
    reject(path, "unsafe path")
    stray.unlink()
    stray.write_bytes(b"unexpected")
    reject(path, "checksum")
    (path / "SHA256SUMS").write_text(checksums(path))
    reject(path, "unexpected delivery file")
    stray.unlink()
    data = json.loads((path / "artifacts.json").read_text())
    next(r for r in data["runtime"] if r["path"] == SERVER)["sha256"] = "0" * 64
    (path / "artifacts.json").write_text(json.dumps(data))
    (path / "SHA256SUMS").write_text(checksums(path))
    reject(path, "runtime differs")
    print("Six candidate integrity tests passed", release["revision"])


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        test(Path(sys.argv[1]), Path(temp) / "dist")
