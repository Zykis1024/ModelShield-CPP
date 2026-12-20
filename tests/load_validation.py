"""Reject incomplete, mispaired and inconsistent load observations."""
import copy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "benchmarks"))
from load_compare import summary


class LoadValidation(unittest.TestCase):
    def test_mutations(self):
        report = json.loads((ROOT / "experiments/phase-22/apple-arm64.json").read_text())
        self.assertEqual(summary(report["data"]), report["summary"])
        for field, value in [("ready_ms", True), ("stream_ms", -1), ("engine_ms", float("nan")),
                             ("answer", "other"), ("peak_mib", 0), ("round", 99), ("bytes", 7)]:
            data = copy.deepcopy(report["data"])
            data["samples"][-1][field] = value
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                summary(data)
        data = report["data"]
        data["samples"].pop()
        with self.assertRaises(RuntimeError):
            summary(data)


if __name__ == "__main__":
    unittest.main()
