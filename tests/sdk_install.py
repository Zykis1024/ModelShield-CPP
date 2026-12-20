"""Install to a new prefix, relocate it and exercise the public interfaces."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

BUILD, CLI, LIB, SSL = sys.argv[1:]
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk/python"))
from modelshield import Admission


def run(*args):
    return subprocess.check_output(args, text=True, timeout=30)


class Consumer(unittest.TestCase):
    def test_relocation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            prefix, build = root / "new SDK", root / "app"
            run("cmake", "--install", BUILD, "--prefix", root / "old")
            (root / "old").rename(prefix)
            run("cmake", "-S", ROOT / "tests/consumer", "-B", build, "-G", "Ninja",
                f"-DModelShield_DIR={prefix}/lib/cmake/ModelShield", f"-DOPENSSL_ROOT_DIR={SSL}")
            run("cmake", "--build", build)
            src = root / "input"
            src.write_bytes(b"x" * 17)
            run(build / "check_cpp", src)
            run(build / "check_c")
            with self.assertRaises(ValueError):
                Admission(LIB)
            api = Admission(prefix / "lib" / LIB)
            for signer in ("a", "recovery"):
                run(CLI, "keygen", root / signer)
            pub = root / "a/publisher.pub.pem"
            store, scratch, key = root / "store", root / "scratch", root / "key"
            scratch.mkdir(mode=0o700)
            run(CLI, "data-keygen", key)
            run(CLI, "trust-init", store, "demo", "lab", pub, root / "recovery/publisher.pub.pem", "1")

            def release(seq):
                package = root / seq
                meta = json.loads(run(CLI, "pack-release", src, package, "demo", "v1",
                                      root / "a/publisher.pem", key, "lab", seq))
                return dict(package=package, public_key=pub, data_key=key, scratch=scratch,
                            trust_store=store, model_id="demo", model_version="v1",
                            payload_sha256=meta["sha256"], max_bytes=17)

            old, new = release("1"), release("2")
            state = store / "trust.state"
            initial = state.read_bytes()
            for bad in ({"max_bytes": 16}, {"payload_sha256": "0" * 64}, {"model_id": "other"}):
                with self.assertRaises(PermissionError):
                    api.admit(**(new | bad))
            for bad in ({"max_bytes": 1 << 64}, {"model_id": "demo\x00other"}, {"payload_sha256": "0"}):
                with self.assertRaises(ValueError):
                    api.admit(**(new | bad))
            self.assertEqual(initial, state.read_bytes())
            api.admit(**new)
            current = state.read_bytes()
            self.assertNotEqual(initial, current)
            with self.assertRaises(PermissionError):
                api.admit(**old)
            self.assertEqual(current, state.read_bytes())
            self.assertFalse(list(scratch.iterdir()))


if __name__ == "__main__":
    unittest.main(argv=sys.argv[:1])
