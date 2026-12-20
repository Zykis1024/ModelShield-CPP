"""Fast, model-free checks for workload accounting and the regression gate."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
import unittest
import xml.etree.ElementTree as xml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "benchmarks"))
from acceptance import replay, save_records
from trust import summarize as trust_summary
from phase7.analysis import distribution, gate, paired, pressure, summarize, trend
from phase7.charts import chart

ARCHIVE = ROOT / "experiments/phase-7"


class Statistics(unittest.TestCase):
    def test_trust_measurements(self):
        evidence = json.loads((ROOT / "experiments/trust/qwen.json").read_text())
        model = json.loads((ROOT / "inference/lock.json").read_text())["model"]
        self.assertEqual(evidence["model_sha256"], model["sha256"])
        self.assertEqual(evidence["scratch_bytes"], model["bytes"])
        rows = evidence["samples"]
        self.assertEqual(len(rows), 18)
        self.assertEqual({(r["trial"], r["path"]) for r in rows},
                         {(i, path) for i in range(1, 7) for path in ("v1", "advance", "restart")})
        self.assertEqual(trust_summary(rows), evidence["medians"])

    def test_quantiles(self):
        self.assertEqual(distribution([100, 5])["p50"], 52.5)
        self.assertIsNone(distribution(range(19))["p95"])
        self.assertIsNone(distribution(range(99))["p99"])
        self.assertEqual(distribution(range(1, 101))["p99"], 99)
        self.assertEqual(distribution(range(1, 102))["p95"], 96)
        for bad in ([], [-1], [float("nan")], [float("inf")]):
            with self.assertRaises(ValueError):
                distribution(bad)

    def test_pairs(self):
        starts = [dict(mode=m, trial=i, ready_ms=v) for m, times in
                  (("raw", [1, 50, 8]), ("sealed", [20, 51, 19]), ("http", [30, 31, 32]))
                  for i, v in enumerate(times)]
        self.assertEqual(paired(starts)["median_delta_ms"], 11)
        with self.assertRaises(ValueError):
            paired(starts[:-1])

    def test_bursts(self):
        batch = dict(concurrency=2, wave=0, wall_ms=200,
                     rows=[dict(code=503, error="model_busy", ms=1), dict(code=200, ms=199)])
        data = pressure([batch], 2, 1)
        self.assertEqual((data["success_ms"]["p50"], data["busy_pct"], data["successful_rps"]),
                         (199, 50, 5))
        batch["rows"][0]["error"] = "model_not_ready"
        with self.assertRaises(ValueError):
            pressure([batch], 2, 1)

    def test_trend(self):
        values = [dict(v=i) for i in range(100)]
        values[47]["v"] = 9999
        self.assertEqual(trend(values, "v")["slope_per_1000"], 1000)


class Archive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = replay(ARCHIVE / "observations.jsonl")
        cls.summary = json.loads((ARCHIVE / "summary.json").read_text())

    def test_replay(self):
        actual = summarize(self.rows)
        self.assertEqual(actual, self.summary)
        svg = chart(self.rows, actual)
        xml.fromstring(svg)
        self.assertEqual(svg, (ARCHIVE / "dashboard.svg").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "roundtrip.jsonl"
            save_records(path, self.rows)
            self.assertEqual(self.rows, replay(path))

    def test_gate(self):
        current = deepcopy(self.summary)
        self.assertFalse(gate(current, self.summary))
        current["paths"]["sealed"]["startup"]["ready_ms"]["p50"] *= 2
        current["soak"]["latency"]["p95"] *= 1.5
        current["soak"]["fds"]["delta"] = 1
        current["soak"]["rss_kib"]["delta"] = 33000
        current["answer_sha256"] = "bad"
        self.assertEqual(len(gate(current, self.summary)), 5)
        current["env"]["threads"] = 2
        with self.assertRaises(ValueError):
            gate(current, self.summary)

    def test_reject_partial_or_inconsistent_run(self):
        for key, field, value in (("soak", "index", 3), ("latency", "answer", "bad"),
                                  ("bursts", "rows", []), ("starts", "trial", 99)):
            bad = deepcopy(self.rows)
            bad[key][0][field] = value
            with self.assertRaises(ValueError):
                summarize(bad)


if __name__ == "__main__":
    unittest.main()
