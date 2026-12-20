"""Controls for the diagnostic comparison boundary."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import candidate_comparison as comparison
from guard_contract import Failure


class Comparison(unittest.TestCase):
    def test_source(self):
        with self.assertRaisesRegex(Failure, "source_pin"):
            comparison.compare(None, None, "b"*40, None, None, "a"*40)

    def test_abi(self):
        pin = "1"*64
        checks = dict.fromkeys(comparison.CHECKS, True)
        report = dict(schema="binaryguard/linux-abi/v1", architecture="amd64", passed=True,
                      sha256=pin, checks=checks, page_bytes=4096)
        comparison.layout(report, "amd64", pin)
        for change in (dict(architecture="arm64"), dict(page_bytes=16384), dict(sha256="2"*64),
                       dict(checks={}), dict(checks=dict(checks, mapped_dynamic=1)), dict(passed=False),
                       dict(checks=dict(checks, unexpected=True))):
            with self.subTest(change=change), self.assertRaises(Failure):
                comparison.layout({**report, **change}, "amd64", pin)


if __name__ == "__main__":
    unittest.main()
