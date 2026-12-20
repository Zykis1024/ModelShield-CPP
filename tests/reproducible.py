"""Synthetic rejection cases. No Docker daemon, registry or network needed."""
import copy
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import reproducible as repro
import runtime_updates as apt
from guard_contract import Failure, load
from release import digest


def elf(count=1):
    data = bytearray(120)
    data[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<Q", data, 32, 64)
    struct.pack_into("<HH", data, 54, 56, 1)
    note = struct.pack("<III4s20s", 4, 20, 3, b"GNU\0", b"x"*20)
    struct.pack_into("<I4xQ16xQ", data, 64, 4, 120, len(note)*count)
    return bytes(data) + note*count


class Rebuild(unittest.TestCase):
    def setUp(self):
        self.primary = dict(revision="1"*40, architecture="arm64", toolchain={"epoch": 200},
                            programs={"cli": "a"}, files={"b": {"mode": 493}},
                            inference_sha256="2"*64, graph_sha256="3"*64)
        self.receipt = dict(schema=1, run_attempt="10:1", job="rebuild",
                            measurement=copy.deepcopy(self.primary), apt={})

    def test_cpu_profile(self):
        for arch, switch in (("amd64", "ON"), ("arm64", "OFF")):
            options = {k: switch for k in ("GGML_AVX", "GGML_AVX2", "GGML_BMI2",
                                           "GGML_SSE42", "GGML_FMA", "GGML_F16C")}
            flags = options | {"GGML_NATIVE": "OFF"}
            repro.reachability.cpu_profile(arch, flags)
            for name in flags:
                wrong = flags | {name: "OFF" if flags[name] == "ON" else "ON"}
                with self.assertRaisesRegex(Failure, "cpu_profile"):
                    repro.reachability.cpu_profile(arch, wrong)

    def test_gnu_note(self):
        self.assertEqual(repro.build_id(elf()), "78"*20)

    def test_bad_notes(self):
        for data in (elf(2), elf(0), elf()[:-1], elf()[:63], elf().replace(b"GNU", b"BAD")):
            with self.assertRaises(Failure):
                repro.build_id(data)

    def test_pair(self):
        repro.compare(self.primary, self.receipt, "10:1")
        for key in self.primary:
            bad = copy.deepcopy(self.receipt)
            bad["measurement"][key] = None
            with self.subTest(key=key), self.assertRaisesRegex(Failure, "rebuild_"):
                repro.compare(self.primary, bad, "10:1")

    def test_replay(self):
        for change in ({"job": "container"}, {"run_attempt": "10:2"}, {"extra": True}):
            with self.assertRaises(Failure):
                repro.compare(self.primary, self.receipt | change, "10:1")

    def test_tree_order_and_permissions(self):
        self.assertEqual(repro.fingerprint(dict(b=2, a=1)), repro.fingerprint(dict(a=1, b=2)))
        self.receipt["measurement"]["files"]["b"]["mode"] = 420
        with self.assertRaisesRegex(Failure, "mismatch_files"):
            repro.compare(self.primary, self.receipt, "10:1")

    def test_regression(self):
        old = load(repro.BASELINE)[0]["targets"]["arm64"]
        new = old | {"database": "other", "high": ["test"], "runtime_bytes": old["runtime_bytes"]+1}
        diff = repro.regression(new, old)
        self.assertEqual(diff["runtime_delta"], 1)
        self.assertEqual(diff["added"], ["test"])
        self.assertEqual(diff["no_longer_seen"], sorted(old["high"]))
        self.assertFalse(diff["database_equal"])


class Updates(unittest.TestCase):
    def setUp(self):
        self.versions = {k: "1.2" for k in apt.PACKAGES}
        self.report = dict(indexes={k: "b"*64 for k in apt.SUITES}, checked=100,
                           packages=self.versions, proposed_lock_sha256=digest(apt.lock_path("arm64")))

    def test_apt_resolution(self):
        for arch in ("amd64", "arm64"):
            lock = apt.lock_path(arch).read_text()
            data = ["a"*64 + "  /var/lib/apt/lists/deb.debian.org_debian_dists_"+s+"_InRelease"
                    for s in apt.SUITES]
            for line in lock.splitlines():
                sha, url = line.split()
                data.append(f"'http://deb.debian.org/{url}' name.deb 123 SHA256:{sha}")
            data += [f"{p} | 1.2 | deb {arch} Packages" for p in self.versions]
            text = "\n".join(data)
            _, versions, proposal = apt.parse(text, arch)
            self.assertEqual((versions, proposal), (self.versions, lock))
            for bad in (text.replace("SHA256:", "MD5Sum:", 1), text+"\n"+data[3],
                        text.replace("_"+arch+".deb", "_other.deb", 1), "\n".join(data[1:])):
                with self.assertRaises(Failure):
                    apt.parse(bad, arch)

    def test_no_update(self):
        self.assertEqual(apt.assess("arm64", self.versions, self.report, 300),
                         {"runtime_drift": {}, "lock_drift": False})

    def test_missing_or_stale(self):
        for change in ({"packages": {}}, {"checked": 9999}, {"checked": -9000},
                       {"proposed_lock_sha256": "bad"}, {"indexes": {}}):
            with self.assertRaises(Failure):
                apt.assess("arm64", self.versions, self.report | change, 300)

    def test_security_update_or_lock_drift(self):
        for change in ({"packages": self.versions | {"libc6": "1.3"}},
                       {"proposed_lock_sha256": "0"*64}):
            policy = {"status": "eligible"}
            result = apt.assess("arm64", self.versions, self.report | change, 300)
            repro.gate(policy, dict(reproducible=True, updates=result, regression={"inference_equal": True}))
            self.assertEqual(policy["status"], "blocked")

    def test_no_automatic_clearance(self):
        for status, same in (("blocked", True), ("eligible", False)):
            policy = {"status": status}
            updates = apt.assess("arm64", self.versions, self.report, 300)
            repro.gate(policy, dict(reproducible=True, updates=updates, regression={"inference_equal": same}))
            self.assertEqual(policy["status"], "blocked")


if __name__ == "__main__":
    unittest.main()
