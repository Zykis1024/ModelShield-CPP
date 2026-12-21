"""Contract tests for unsigned comparison and fresh policy replay."""
import copy
import json
import subprocess
import tempfile
from unittest.mock import patch
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import clearance as gate
from guard_contract import Failure


class Binding(unittest.TestCase):
    def setUp(self):
        pins = gate.load(gate.joint_gate.LOCK)[0]
        self.targets = {arch: dict(programs={"a": "1"*64, "b": "2"*64},
                                   observations={"ok": 1}, policy={"blocking": 1})
                        for arch in gate.supply.ARCHES}
        self.index = dict(revision="a"*40, run_attempt="12:1", status="blocked")
        self.row = dict(schema=1, revision="a"*40, run_attempt="12:1", index_sha256="b"*64,
                        comparison_revision=gate.candidate_comparison.SOURCE,
                        comparison_tool_sha256="c"*64, gateway_revision=pins["gateway_revision"],
                        published_revision=pins["binaryguard_revision"],
                        dependency_status="blocked", targets=copy.deepcopy(self.targets))

    def verify(self, row):
        gate.bind(self.index, "b"*64, row, self.targets)

    def test_receipt_ignores_python_and_inherited_stdout(self):
        def noisy():
            print("test diagnostic")
            subprocess.run([sys.executable, "-c", "print('native diagnostic')"], check=True)
            return {"status": "blocked"}

        with tempfile.TemporaryDirectory() as tmp, patch.object(gate, "replay", noisy):
            path = Path(tmp) / "receipt.json"
            self.assertEqual(gate.emit(path), "blocked")
            self.assertEqual(json.loads(path.read_text()), {"status": "blocked"})
            with self.assertRaises(FileExistsError):
                gate.emit(path)

    def test_projection(self):
        self.verify(self.row)
        for key, value in (("run_attempt", "12:2"), ("index_sha256", "d"*64),
                           ("gateway_revision", "d"*40), ("comparison_revision", "a"*40),
                           ("published_revision", "d"*40), ("comparison_tool_sha256", ""),
                           ("dependency_status", "eligible"), ("schema", True), ("extra", None)):
            with self.subTest(key=key), self.assertRaises(Failure):
                self.verify(self.row | {key: value})

    def test_target_confusion(self):
        for arch in self.targets:
            for key, value in (("observations", {"ok": True}), ("policy", {"blocking": 0}),
                               ("programs", {"a": "1"*64, "b": "1"*64})):
                bad = copy.deepcopy(self.row)
                bad["targets"][arch][key] = value
                with self.assertRaises(Failure):
                    self.verify(bad)
            bad = copy.deepcopy(self.row)
            del bad["targets"][arch]
            with self.assertRaises(Failure):
                self.verify(bad)


if __name__ == "__main__":
    unittest.main()
