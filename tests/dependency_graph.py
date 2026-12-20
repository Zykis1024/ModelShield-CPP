"""Graph invariants plus negative controls on the actual archived native candidate."""

import copy
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import reachability as reach
from elf_facts import parse_deps
from guard_contract import Failure
from release import CLI, SERVER

LOADER = "lib/ld-test.so"


def node(name, *deps):
    return {"soname": name, "needed": sorted(deps),
            "interpreter": None if name else "/" + LOADER}


class Dependencies(unittest.TestCase):
    def setUp(self):
        self.files = {SERVER: node(None, "a.so", "b.so"), CLI: node(None, "a.so"),
                      "lib/a.so": node("a.so", "c.so"), "lib/b.so": node("b.so", "c.so"),
                      "lib/c.so": node("c.so", "b.so"), LOADER: node("ld-test.so")}

    def graph(self):
        return reach.closure(self.files, SERVER, LOADER)

    def test_cycles_and_shortest_path(self):
        graph = self.graph()
        self.assertEqual(graph["transitive"], ["lib/c.so"])
        self.assertEqual(graph["paths"]["lib/c.so"], [SERVER, "lib/a.so", "lib/c.so"])
        self.assertEqual(len(graph["paths"]), 5)
        self.assertEqual(len(graph["edges"]), 6)
        self.assertNotIn(CLI, graph["paths"])

    def test_missing_or_ambiguous_library(self):
        library = self.files.pop("lib/c.so")
        with self.assertRaisesRegex(Failure, "unresolved_dependency"):
            self.graph()
        self.files.update({"lib/c.so": library, "lib/x/c.so": library})
        with self.assertRaisesRegex(Failure, "ambiguous_library"):
            self.graph()

    def test_loader_and_soname(self):
        self.files[SERVER]["interpreter"] = "/other/ld-test.so"
        with self.assertRaisesRegex(Failure, "wrong_loader"):
            self.graph()
        self.files[SERVER]["interpreter"] = "/" + LOADER
        self.files["lib/a.so"]["soname"] = "other.so"
        with self.assertRaisesRegex(Failure, "wrong_soname"):
            self.graph()

    def test_interpreter_also_in_needed(self):
        self.files[SERVER]["needed"].append("ld-test.so")
        graph = self.graph()
        sbom = reach.dependencies({"graphs": {SERVER: graph}})
        root, = [row for row in sbom if row["ref"] == "file:" + SERVER]
        self.assertEqual(root["dependsOn"].count("file:" + LOADER), 1)

    def test_ninja_coverage(self):
        targets = ["modelshield-cli.dir/main.o", "modelshield-server.dir/main.o",
                   "ggml/a.o", "llama.dir/l.o", "modelshield-cli", "modelshield-server"]
        text = "\n\n".join(f"{t}: #deps 1, deps mtime 123 (VALID)\n    /include/ext/pb_ds/header"
                           for t in targets)
        data = parse_deps(text)
        self.assertEqual(data["pbds_objects"], 4)
        self.assertEqual(data, parse_deps(text.replace("123", "456")))
        for altered in (text.replace("VALID", "STALE"), text.replace("#deps 1", "#deps 2"),
                        text.rsplit("\n\n", 1)[0], text + "\n\n" + text):
            with self.assertRaises(ValueError):
                parse_deps(altered)

    def test_anonymous_alias(self):
        self.files["lib/a.so"]["needed"] = ["other/c.so"]
        with self.assertRaisesRegex(Failure, "unresolved_dependency"):
            self.graph()

    def test_no_automatic_clearance(self):
        for cve in [*reach.SIGNALS.values(), "CVE-2026-102010"]:
            row = {"vulnerability": {"name": cve}, "status": "under_investigation",
                   "status_notes": "Pending review."}
            reports = {"openvex.json": {"statements": [row]}}
            reach.annotate(reports, {"signals": {cve: {"feature": "test", "importers": []}}})
            self.assertEqual(row["status"], "under_investigation")
            self.assertIn("reachability.json", row["status_notes"])


def candidate(source):
    result = reach.analyze(source)
    print(json.dumps(result["sizes"], sort_keys=True))
    print(json.dumps(result["signals"], sort_keys=True))
    with tempfile.TemporaryDirectory() as temp:
        dest = Path(temp) / "copy"
        shutil.copytree(source, dest)
        evidence = dest / "build-evidence.json"
        original = json.loads(evidence.read_bytes())
        accept = dest / "acceptance.json"
        cases = json.loads(accept.read_bytes())
        lib = next(p for p in result["owners"] if p.endswith("/libzstd.so.1"))
        for issue in ("lib_substitution", "fake_signal", "wrong_compiler", "wrong_root",
                      "missing_snapshot", "unobserved", "extra", "unused", "changed_link"):
            data, smoke = copy.deepcopy((original, cases))
            snapshots = smoke["cases"]["valid"]["snapshots"]
            if issue == "lib_substitution":
                data["elf"][lib]["sha256"] = "0"*64
            elif issue == "fake_signal":
                signals = data["elf"][lib]["signals"]
                signals["catalog"] = not signals["catalog"]
            elif issue == "wrong_compiler":
                data["compile"]["edges"] = 0
            elif issue == "wrong_root":
                data["elf"][SERVER]["needed"] = []
            elif issue == "missing_snapshot":
                smoke["cases"]["wrong_pin"]["snapshots"].pop()
            elif issue == "unobserved":
                snapshots[1]["files"].pop()
            elif issue == "extra":
                snapshots[2]["files"].append("lib/extra.so")
            elif issue == "unused":
                for row in data["elf"].values():
                    if "libzstd.so.1" in row["needed"]:
                        row["needed"].remove("libzstd.so.1")
            else:
                data["compile"]["archives"]["modelshield-cli"].append("libllama.a")
            evidence.write_text(json.dumps(data))
            accept.write_text(json.dumps(smoke))
            try:
                if issue == "fake_signal":
                    reach.native_recheck(dest)
                else:
                    reach.analyze(dest)
            except Failure:
                continue
            raise AssertionError("accepted modified evidence " + issue)
    print("Nine native evidence controls passed")


if __name__ == "__main__":
    if len(sys.argv) == 2:
        candidate(Path(sys.argv[1]))
    else:
        unittest.main()
