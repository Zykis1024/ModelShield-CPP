"""Recheck the archived joint run without Docker, keys, weights or the gateway checkout."""

import copy
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "integration/modelshield"
sys.path.insert(0, str(TOOLS))
from report import analyze

DATA = ROOT / "experiments/phase-9"
RUN = json.loads((DATA / "observations.json").read_text())


class JointReport(unittest.TestCase):
    def test_replay(self):
        self.assertEqual(analyze(RUN), json.loads((DATA / "summary.json").read_text()))
        for name in ("run.py", "peer.py"):
            self.assertEqual(
                hashlib.sha256((DATA / "run.py.txt" if name == "run.py" else TOOLS / name).read_bytes()).hexdigest(),
                RUN["harness"][name],
            )
        lock = json.loads((ROOT / "inference/lock.json").read_text())
        self.assertEqual(RUN["model_sha256"], lock["model"]["sha256"])

    def test_pair_integrity(self):
        for key, value in (
            ("via", "gateway"),
            ("digest", "bad"),
            ("ms", -2),
            ("case", "pair-1"),
            ("finish", "stop"),
            ("request_id", RUN["valid"]["requests"][0]["request_id"]),
        ):
            with self.subTest(key):
                data = copy.deepcopy(RUN)
                data["valid"]["requests"][12][key] = value
                with self.assertRaises(ValueError):
                    analyze(data)

    def test_accounting(self):
        for target, group, field in (
            ("valid", "counters", "model_busy"),
            ("invalid", "final", "loads"),
            ("valid", "final", "attempts"),
        ):
            data = copy.deepcopy(RUN)
            data[target][group][field] += 1
            with self.assertRaises(ValueError):
                analyze(data)

    def test_partial_run(self):
        data = copy.deepcopy(RUN)
        data["valid"]["requests"].pop()
        with self.assertRaises(ValueError):
            analyze(data)


if __name__ == "__main__":
    unittest.main()
