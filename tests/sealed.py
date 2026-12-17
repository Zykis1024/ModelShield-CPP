"""ModelShield sealed v1 acceptance checks with throwaway keys and synthetic bytes."""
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
OPENSSL = sys.argv.pop(1)
CHUNK = 65536
DATA = bytes(range(256)) * 512 + b"end"


class Sealed(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="sealed 测试 ")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.keys = self.root / "publisher"
        self.secret = self.keys / "publisher.pem"
        self.public = self.keys / "publisher.pub.pem"
        self.data_key = self.root / "data.key"
        self.source = self.root / "model"
        self.source.write_bytes(DATA)
        self.pkg = self.root / "demo.mspkg"
        self.payload = self.pkg / "weights.bin"
        self.manifest = self.pkg / "manifest.json"
        self.out = self.root / "out"
        self.run_cli("keygen", self.keys)
        self.created = self.run_cli("data-keygen", self.data_key)

    def run_cli(self, *args, error=None, **kwargs):
        result = subprocess.run([CLI, *args], capture_output=True, stdin=subprocess.DEVNULL,
                                timeout=12, **kwargs)
        if error:
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(result.stdout, b"")
            self.assertEqual(result.stderr, f"modelshield: {error}\n".encode())
            self.assertFalse(list(self.root.glob(".modelshield-*")))
        else:
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, b"")
            return json.loads(result.stdout)

    def pack(self, **kwargs):
        return self.run_cli("pack-sealed", self.source, self.pkg, "demo", "v1",
                            self.secret, self.data_key, **kwargs)

    def reject(self, error, *release, key=None, pub=None):
        args = (pub or self.public, key or self.data_key, *release)
        self.run_cli("verify-sealed", self.pkg, *args, error=error)
        self.run_cli("extract-sealed", self.pkg, self.out, *args, error=error)
        self.assertFalse(self.out.exists())

    def resign(self, info):
        self.manifest.write_text(json.dumps(info, separators=(",", ":")) + "\n", encoding="ascii")
        subprocess.run([OPENSSL, "pkeyutl", "-sign", "-rawin", "-inkey", self.secret,
                        "-in", self.manifest, "-out", self.pkg / "manifest.sig"],
                       check=True, capture_output=True, timeout=10)

    def test_roundtrip(self):
        info = self.pack()
        self.assertEqual(set(p.name for p in self.pkg.iterdir()),
                         {"manifest.json", "manifest.sig", "weights.bin"})
        payload = self.payload.read_bytes()
        self.assertEqual(info, dict(format="modelshield-sealed", version=1,
                                    signature="Ed25519", cipher="secretstream-xchacha20poly1305",
                                    chunk_bytes=CHUNK, plaintext_bytes=len(DATA), model_id="demo",
                                    model_version="v1", payload="weights.bin",
                                    bytes=len(DATA)+24+3*17, sha256=hashlib.sha256(payload).hexdigest()))
        self.assertEqual(len(payload), info["bytes"])
        self.assertNotIn(DATA[:128], payload)
        self.secret.unlink()
        self.assertEqual(self.run_cli("verify-sealed", self.pkg, self.public, self.data_key), info)
        self.assertFalse(self.out.exists())
        self.assertEqual(self.run_cli("extract-sealed", self.pkg, self.out, self.public,
                                      self.data_key, "demo", "v1"), info)
        self.assertEqual(self.out.read_bytes(), DATA)
        self.assertEqual(self.out.stat().st_mode & 0o077, 0)

    def test_boundaries(self):
        self.source.write_bytes(b"")
        self.pack(error="invalid_size")
        self.assertFalse(self.pkg.exists())
        for length in (1, CHUNK-1, CHUNK, CHUNK+1, 2*CHUNK, 2*CHUNK+1):
            with self.subTest(length=length):
                self.source.write_bytes(DATA[:length])
                dest = self.root / str(length)
                out = self.root / f"out-{length}"
                metadata = self.run_cli("pack-sealed", self.source, dest, "a", "v1",
                                        self.secret, self.data_key)
                self.assertEqual(metadata["bytes"], length+24+17*((length+CHUNK-1)//CHUNK))
                self.run_cli("extract-sealed", dest, out, self.public, self.data_key)
                self.assertEqual(out.read_bytes(), DATA[:length])

    def test_randomized(self):
        first = self.pack()
        second = self.root / "second"
        other = self.run_cli("pack-sealed", self.source, second, "demo", "v1",
                             self.secret, self.data_key)
        self.assertNotEqual(first["sha256"], other["sha256"])
        self.assertNotEqual(self.payload.read_bytes()[:24], (second / "weights.bin").read_bytes()[:24])
        self.payload.write_bytes((second / "weights.bin").read_bytes())
        self.reject("digest_mismatch")

    def test_keys(self):
        self.assertEqual(self.created, {"created": True, "key_bytes": 32})
        self.assertEqual(self.data_key.stat().st_size, 32)
        self.assertEqual(self.data_key.stat().st_mode & 0o077, 0)
        self.pack()
        other = self.root / "other.key"
        self.run_cli("data-keygen", other)
        self.reject("authentication_failed", key=other)
        self.reject("invalid_data_key", key=self.secret)
        self.reject("invalid_data_key", key=self.public)
        for length in (0, 31, 33):
            other.write_bytes(b"x"*length)
            self.reject("invalid_data_key", key=other)
        self.data_key.chmod(0o644)
        self.reject("data_key_permissions")

    def test_key_paths(self):
        alias = self.root / "alias"
        os.link(self.data_key, alias)
        self.run_cli("pack-sealed", alias, self.pkg, "demo", "v1", self.secret, self.data_key,
                     error="key_is_payload")
        self.data_key.chmod(0o644)
        self.pack(error="data_key_permissions")
        self.data_key.chmod(0o600)
        self.pack()
        link = self.root / "key-link"
        link.symlink_to(self.data_key)
        self.reject("open_failed", key=link)
        self.payload.unlink()
        self.payload.symlink_to(self.source)
        self.reject("open_failed")

    def test_truncation(self):
        self.pack()
        original = self.payload.read_bytes()
        for data in (b"", original[:24], original[:24+CHUNK+17], original[:-1], original+b"x"):
            self.payload.write_bytes(data)
            self.reject("size_mismatch")

    def test_stream_auth(self):
        info = self.pack()
        raw = self.payload.read_bytes()
        frame = CHUNK+17
        first = raw[24:24+frame]
        second = raw[24+frame:24+2*frame]
        tail = raw[24+2*frame:]
        def flip(offset):
            return raw[:offset] + bytes([raw[offset] ^ 1]) + raw[offset+1:]
        for changed in (flip(0), flip(24), flip(len(raw)-1), raw[:24]+second+first+tail,
                        raw[:24]+first+first+tail):
            self.payload.write_bytes(changed)
            # Keep the digest and publisher signature valid to exercise secretstream itself.
            self.resign(dict(info, sha256=hashlib.sha256(changed).hexdigest()))
            self.reject("authentication_failed")

    def test_signature_order(self):
        self.pack()
        other = self.root / "other"
        self.run_cli("keygen", other)
        missing = self.root / "absent.key"
        self.reject("signature_invalid", key=missing, pub=other/"publisher.pub.pem")
        self.reject("release_mismatch", "demo", "v2", key=missing)
        self.manifest.write_bytes(b"{}")
        self.reject("signature_invalid", key=missing)

    def test_schema(self):
        info = self.pack()
        for changes, error in [
                (dict(cipher="unknown"), "unsupported_cipher"),
                (dict(chunk_bytes=0), "unsupported_chunk_size"),
                (dict(plaintext_bytes=0), "invalid_size"),
                (dict(plaintext_bytes=2**36+1), "invalid_size"),
                (dict(bytes=info["bytes"]+1), "invalid_size"),
                (dict(sha256="0"*64), "digest_mismatch"),
                (dict(model_version="v2"), "authentication_failed")]:
            with self.subTest(changes=changes):
                self.resign(dict(info, **changes))
                self.reject(error)

    def test_no_downgrade(self):
        self.pack()
        self.run_cli("verify", self.pkg, self.public, error="unsupported_format")
        self.run_cli("extract-signed", self.pkg, self.out, self.public, error="unsupported_format")
        self.run_cli("inspect", self.pkg, error="unexpected_entry")
        for kind, error in [("signed", "unsupported_format"), ("plain", "missing_entry")]:
            other = self.root / kind
            keys = [self.secret] if kind == "signed" else []
            self.run_cli("pack-"+kind, self.source, other, "demo", "v1", *keys)
            self.run_cli("extract-sealed", other, self.out, self.public, self.data_key, error=error)
            self.assertFalse(self.out.exists())

    def test_no_overwrite(self):
        self.pack()
        self.pack(error="destination_exists")
        self.run_cli("data-keygen", self.data_key, error="destination_exists")
        self.run_cli("verify-sealed", self.pkg, self.public, self.data_key)
        self.out.write_bytes(b"keep")
        self.run_cli("extract-sealed", self.pkg, self.out, self.public, self.data_key,
                     error="destination_exists")
        self.assertEqual(self.out.read_bytes(), b"keep")

    def test_write_failure(self):
        def limit():
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (1024, 1024))

        self.pack(error="write_failed", preexec_fn=limit)
        self.assertFalse(self.pkg.exists())
        self.pack()
        self.run_cli("extract-sealed", self.pkg, self.out, self.public, self.data_key,
                     error="write_failed", preexec_fn=limit)
        self.assertFalse(self.out.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
