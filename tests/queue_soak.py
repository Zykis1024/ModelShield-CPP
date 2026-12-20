"""Mutations of synthetic telemetry must invalidate the experiment."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "benchmarks"))
from queue_soak import reconcile, trend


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

    def test_window(self):
        self.assertEqual(trend([4, 6, 12, 6, 8, 4, 6, 6]),
                         dict(window=2, first=5, last=6, maximum=12, delta=1))


if __name__ == "__main__":
    unittest.main()
