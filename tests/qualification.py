"""Exercise tree byte framing, names and modes independently of the current checkout."""
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from guard_contract import Failure
from qualification import MANIFEST, git, snapshot, supplements


class Sources(unittest.TestCase):
    def test_supplement_drift(self):
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            git(root, "init", "-q")
            path = root / MANIFEST
            path.parent.mkdir()
            path.write_text("{}")
            extra = root / "control"
            extra.write_text("a")
            git(root, "add", "-A")
            with patch("qualification.EXTRAS", ("control",)):
                before = supplements(root)
                extra.write_text("b")
                git(root, "add", "control")
                self.assertNotEqual(before, supplements(root))
                git(root, "update-index", "--chmod=+x", "control")
                with self.assertRaisesRegex(Failure, "mode_drift"):
                    supplements(root)

    def test_source_bytes_modes_and_names(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            git(root, "init", "-q")

            def commit():
                git(root, "add", "-A")
                git(root, "-c", "user.name=Fixture", "-c", "user.email=test@example.org",
                    "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null",
                    "commit", "-qm", "fixture")
                return git(root, "rev-parse", "HEAD").strip().decode()

            path = root / "a b"
            path.write_bytes(b"abc")
            first = commit()
            before = snapshot(root, first)
            path.write_bytes(b"ab")
            values = [before, snapshot(root, commit())]
            path.chmod(0o755)
            values.append(snapshot(root, commit()))
            os.rename(path, root / "a\tb")
            values.append(snapshot(root, commit()))
            self.assertEqual(len({v["sha256"] for v in values}), 4)
            self.assertEqual(snapshot(root, first), before)
            path.symlink_to("missing")
            with self.assertRaisesRegex(Failure, "non_regular_file"):
                snapshot(root, commit())
            with self.assertRaises(Failure):
                snapshot(root, "HEAD")


if __name__ == "__main__":
    unittest.main()
