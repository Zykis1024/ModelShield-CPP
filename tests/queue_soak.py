"""Mutations of synthetic telemetry must invalidate the experiment."""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "benchmarks"))
from queue_soak import c, reconcile, trend, verify_profile


class Samples(unittest.TestCase):
    def setUp(self):
        self.rows = [dict(event="generation", status="ok", request_id=rid, serial=i+8,
                          generated_tokens=16, initial_kv_position=-1, queue_us=i*1400,
                          fds=8-i, rss_kib=540000) for i, rid in enumerate("cab")]
        self.replies = [dict(code=200, id=rid, answer=rid) for rid in "abc"]

    def verify(self):
        return reconcile(self.rows, self.replies, 7, {rid: rid for rid in "abc"})

    def test_permutation(self):
        self.assertEqual(self.verify(), 10)

    def test_corruptions(self):
        for key, value in (("serial", 9), ("request_id", "b"), ("initial_kv_position", 0),
                           ("generated_tokens", 15), ("metrics_error", True), ("rss_kib", -1),
                           ("fds", False), ("queue_us", -1), ("status", "timeout")):
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                self.rows[0] = {**self.rows[0], key: value}
                try:
                    self.verify()
                finally:
                    self.setUp()

    def test_answer_swap(self):
        self.replies[1]["answer"] = "c"
        with self.assertRaisesRegex(RuntimeError, "state divergence"):
            self.verify()

    def test_paced_samples(self):
        rows = [dict(wave=i, elapsed_ms=i*5000+100, requests=2+3*(i+1)+2*(i//8+1),
                     fds=6, rss_kib=550000, max_ms=95) for i in range(121)]
        total = rows[-1]["requests"]
        verify_profile("10m", rows, total)
        for field, value in (("wave", False), ("elapsed_ms", 5000), ("requests", 8), ("fds", 0)):
            with self.assertRaises(RuntimeError):
                verify_profile("10m", [rows[0] | {field: value}, *rows[1:]], total)
        for change in (dict(fds=8), dict(rss_kib=570000)):
            with self.assertRaises(RuntimeError):
                verify_profile("10m", rows[:80] + [r | change for r in rows[80:]], total)
        with self.assertRaises(RuntimeError):
            verify_profile("10m", rows[:-1], total)
        with self.assertRaises(RuntimeError):
            verify_profile("10m", rows, total-1)

    def test_recorded_hour(self):
        path = Path(__file__).resolve().parents[1] / "experiments/queue/hour.json"
        report = json.loads(path.read_bytes())
        rows = report["samples"]
        self.assertEqual(report["schema"], 2)
        self.assertEqual(report["profile"], "1h")
        self.assertEqual(report["model_sha256"], c.LOCK["model"]["sha256"])
        self.assertEqual(report["llama_revision"], c.LOCK["llama_cpp"]["revision"])
        verify_profile("1h", rows, report["requests"])
        self.assertEqual(report["waves"], len(rows))
        self.assertEqual(report["loads"], 1)
        self.assertEqual(report["faults"], 2*((len(rows)+7)//8))
        self.assertEqual(report["successful_generations"], 2 + 3*len(rows))
        self.assertEqual(report["requests"], report["successful_generations"] + report["faults"])
        self.assertTrue(3600 <= report["duration_s"] < 3605)
        self.assertAlmostEqual(report["duration_s"], rows[-1]["elapsed_ms"]/1000, delta=0.5)
        for key in ("fds", "rss_kib"):
            self.assertEqual(report["last_generation_"+key], trend([row[key] for row in rows]))

    def test_window(self):
        self.assertEqual(trend([4, 6, 12, 6, 8, 4, 6, 6]),
                         dict(window=2, first=5, last=6, maximum=12, delta=1))


if __name__ == "__main__":
    unittest.main()
