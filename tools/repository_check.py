"""Inspect the Git index without writing file contents or private paths to CI logs."""
from pathlib import PurePosixPath
import re
import subprocess
import sys

PRIVATE = re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----\s+[A-Za-z0-9+/=]{16,}")
HOME = re.compile(rb"(?i)(?<![a-z0-9_.-])(?:/Users[/]|/home[/]|[a-z]:[\\/]users[\\/]|/private/var/folders[/])[^/\\\s]+")
SUFFIXES = (".key", ".pem", ".p12", ".pfx", ".jks", ".kdbx", ".gguf", ".safetensors",
            ".bin", ".mspkg", ".onnx", ".sqlite", ".sqlite3", ".log", ".kubeconfig",
            ".permit", ".tar", ".tgz", ".tar.gz", ".zip", ".dmp", ".core")
SENSITIVE = {"id_rsa", "id_ed25519", "trust.state", ".trust.pending", "kubeconfig", ".netrc", ".npmrc", ".env"}


def reason(path, data):
    parts = PurePosixPath(path.lower()).parts
    name = parts[-1]
    if (set(parts) & {".ssh", ".aws", ".kube", "secrets", "keys"} or
            parts[0] in {"build", "dist", "weights", "models", "artifacts"} or
            any(p.endswith(".mspkg") for p in parts) or name in SENSITIVE or
            (name.startswith(".env.") and name != ".env.example") or name.endswith(SUFFIXES)):
        return "local file"
    if data.startswith((b"\x7fELF", b"version https://git-lfs.github.com/spec/")):
        return "binary or LFS object"
    if PRIVATE.search(data):
        return "private key material"
    if HOME.search(data):
        return "local home path"
    return None


def check_index():
    rows = subprocess.check_output(["git", "ls-files", "--stage", "-z"]).split(b"\0")
    failures = 0
    for row in filter(None, rows):
        meta, path = row.split(b"\t", 1)
        mode, oid, stage = meta.split()
        if stage != b"0" or mode not in (b"100644", b"100755"):
            issue = "unmerged entry, link or submodule"
        elif int(subprocess.check_output(["git", "cat-file", "-s", oid])) > 5 * 1024 * 1024:
            issue = "large asset"
        else:
            issue = reason(path.decode(errors="replace"), subprocess.check_output(
                ["git", "cat-file", "blob", oid]))
        if issue:
            failures += 1
            print(f"Blocked {issue} (index object {oid[:12].decode()})", file=sys.stderr)
    if failures:
        raise SystemExit(1)
    print(f"Checked {len(rows) - 1} staged files")


def self_test():
    marker = b"-----BEGIN " + b"PRIVATE KEY-----"
    for path, content, expected in (
        ("src/signature.cpp", marker + b'"', None),
        (".env.example", b"MODE=demo", None),
        ("docs/fixture.md", marker + b"\r\n" + b"A" * 32, "private key material"),
        ("doc", b"https://example.org/home/" + b"license/", None),
        ("doc", b"/Us" + b"ers/demo/project", "local home path"),
        ("doc", b"C:" + b"\\Users\\demo\\x", "local home path"),
        ("example", b"\x7fELF", "binary or LFS object"),
        ("pointer", b"version https://" + b"git-lfs.github.com/spec/v1", "binary or LFS object"),
        ("deployment/trust.state", b"snapshot", "local file"),
        ("recovery.permit", b"approval", "local file"),
        ("demo.MSPKG/manifest.json", b"", "local file"),
        ("docs/sample.GGUF", b"", "local file"),
        ("tests/.env.local", b"", "local file"),
    ):
        if reason(path, content) != expected:
            raise SystemExit("Repository policy self-test failed")
    print("Repository policy self-test passed")


if __name__ == "__main__":
    self_test()
    check_index()
