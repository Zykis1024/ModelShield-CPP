"""Black-box tests with independent JSON and SHA-256 implementations."""
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import tempfile
import unittest

CLI = sys.argv.pop(1)
DATA = b"\0ABC\xff\r\n" * 10001


class Packages(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="models with spaces ")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / "合成 input.bin"
        self.source.write_bytes(DATA)
        self.pkg = self.root / "sample"
        self.manifest = self.pkg / "manifest.json"
        self.payload = self.pkg / "weights.bin"
        self.out = self.root / "output.bin"

    def call(self, *args, error=None, **kwargs):
        proc = subprocess.run([CLI, *args], capture_output=True, timeout=10, **kwargs)
        if error:
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self.assertEqual(proc.stdout, b"")
            self.assertEqual(proc.stderr, f"modelshield: {error}\n".encode())
        else:
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stderr, b"")
            return proc.stdout

    def pack(self):
        return self.call("pack-plain", self.source, self.pkg, "demo.Q4_0", "v1.0-rc")

    def test_roundtrip(self):
        raw = self.pack()
        expected = dict(format="modelshield-plain", version=1, model_id="demo.Q4_0",
                        model_version="v1.0-rc", payload="weights.bin", bytes=len(DATA),
                        sha256=hashlib.sha256(DATA).hexdigest())
        self.assertEqual(raw, (json.dumps(expected, separators=(",", ":")) + "\n").encode())
        self.assertEqual(self.manifest.read_bytes(), raw)
        self.assertEqual(self.call("inspect", self.pkg), raw)
        self.assertEqual(self.call("extract-plain", self.pkg, self.out), raw)
        self.assertEqual(self.out.read_bytes(), DATA)
        self.assertEqual(self.source.read_bytes(), DATA)
        for path in [self.out, self.manifest, self.payload, self.pkg]:
            self.assertEqual(path.stat().st_mode & 0o077, 0)

    def test_block_sizes(self):
        for n in [1, 65535, 65536, 65537, 131072]:
            data = (DATA * 2)[:n]
            self.source.write_bytes(data)
            info = json.loads(self.call("info", self.source))
            self.assertEqual(info, dict(bytes=n, sha256=hashlib.sha256(data).hexdigest()))
            target = self.root / str(n)
            self.call("pack-plain", self.source, target, "a", "1")
            self.assertEqual((target / "weights.bin").read_bytes(), data)

    def test_invalid_inputs(self):
        self.call("info", self.out, error="open_failed")
        self.call("info", self.root, error="invalid_file")
        self.source.write_bytes(b"")
        self.call("pack-plain", self.source, self.pkg, "demo", "v1", error="invalid_size")
        self.assertFalse(self.pkg.exists())
        self.assertFalse(list(self.root.glob(".modelshield-*")))
        os.mkfifo(self.out)
        self.call("info", self.out, error="invalid_file")

    def test_metadata(self):
        for label in ["", "x" * 65, ".", "../outside", "bad\n", "x y", 'x"', "中文"]:
            self.call("pack-plain", self.source, self.pkg, label, "1", error="invalid_metadata")
            self.assertFalse(self.pkg.exists())
        self.call("pack-plain", self.source, self.pkg, "demo", "", error="invalid_metadata")

    def test_strict_manifest(self):
        raw = self.pack()
        size = str(len(DATA)).encode()
        for old, new, code in [
            (b'"version":1', b'"version":2', "unsupported_version"),
            (b'modelshield-plain', b'modelshield-sealed', "unsupported_format"),
            (b'"version":1', b'"version":1,"version":1', "invalid_manifest"),
            (b'"version":1', b'"version":1,"other":true', "invalid_manifest"),
            (b'weights.bin', b'../other', "invalid_manifest"),
            (b'demo.Q4_0', b'../x', "invalid_metadata"),
            (b'"sha256":"', b'"sha256":"A', "invalid_digest"),
            (b'}\n', b'}\n\0', "invalid_manifest"),
            (size, b"0", "invalid_size"),
            (size, b"68719476737", "invalid_size"),
            (size, b"18446744073709551616", "invalid_manifest"),
            (size, b"-1", "invalid_manifest"),
            (size, b"01", "invalid_manifest"),
            (size, b"1.0", "invalid_manifest"),
        ]:
            with self.subTest(new=new):
                self.manifest.write_bytes(raw.replace(old, new, 1))
                self.call("inspect", self.pkg, error=code)
        for data in [b"", b"x" * 4097]:
            self.manifest.write_bytes(data)
            self.call("inspect", self.pkg, error="invalid_manifest_size")

    def test_corruption(self):
        self.pack()
        for data, code in [(DATA[:-1], "size_mismatch"), (DATA+b"x", "size_mismatch"),
                           (b"X"+DATA[1:], "digest_mismatch")]:
            self.payload.write_bytes(data)
            self.call("inspect", self.pkg, error=code)
            self.call("extract-plain", self.pkg, self.out, error=code)
            self.assertFalse(self.out.exists())
            self.assertFalse(list(self.root.glob(".modelshield-*")))

    def test_unsigned_boundary(self):
        # A matching rewrite is intentionally indistinguishable in the plain format.
        manifest = json.loads(self.pack())
        self.payload.write_bytes(DATA[::-1])
        manifest["sha256"] = hashlib.sha256(DATA[::-1]).hexdigest()
        self.manifest.write_text(json.dumps(manifest, separators=(",", ":")) + "\n")
        self.assertEqual(json.loads(self.call("inspect", self.pkg)), manifest)

    def test_layout(self):
        self.pack()
        extra = self.pkg / "manifest.sig"
        extra.touch()
        self.call("inspect", self.pkg, error="unexpected_entry")
        extra.unlink()
        self.manifest.unlink()
        self.call("inspect", self.pkg, error="missing_entry")
        self.manifest.symlink_to(self.source)
        self.call("inspect", self.pkg, error="open_failed")

    def test_links(self):
        self.pack()
        self.payload.unlink()
        self.payload.symlink_to(self.source)
        self.call("inspect", self.pkg, error="open_failed")
        self.call("info", self.payload, error="open_failed")
        self.out.symlink_to(self.pkg)
        self.call("inspect", self.out, error="invalid_directory")

    def test_no_overwrite(self):
        raw = self.pack()
        self.call("pack-plain", self.source, self.pkg, "other", "v2", error="destination_exists")
        self.assertEqual(self.manifest.read_bytes(), raw)
        self.out.write_bytes(b"keep")
        self.call("extract-plain", self.pkg, self.out, error="destination_exists")
        self.assertEqual(self.out.read_bytes(), b"keep")
        link = self.root / "dangling"
        link.symlink_to(self.root / "absent")
        self.call("extract-plain", self.pkg, link, error="destination_exists")
        self.assertTrue(link.is_symlink())

    def test_write_failure(self):
        def limit_output():
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (1024, 1024))

        self.call("pack-plain", self.source, self.pkg, "demo", "v1",
                  error="write_failed", preexec_fn=limit_output)
        self.assertFalse(self.pkg.exists())
        self.assertFalse(list(self.root.glob(".modelshield-*")))

    def test_concurrent_publish(self):
        def publish(label):
            return subprocess.run([CLI, "pack-plain", self.source, self.pkg, label, "v1"],
                                  capture_output=True, timeout=10)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(publish, ["one", "two"]))
        self.assertEqual(sorted(x.returncode for x in results), [0, 1])
        winner, loser = sorted(results, key=lambda x: x.returncode)
        self.assertEqual(loser.stderr, b"modelshield: destination_exists\n")
        self.assertEqual(self.call("inspect", self.pkg), winner.stdout)
        self.assertFalse(list(self.root.glob(".modelshield-*")))


if __name__ == "__main__":
    unittest.main(verbosity=2)
