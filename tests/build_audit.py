"""Check mutations of genuine compiler evidence without executing any product."""
from copy import deepcopy
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from build_audit import PROGRAMS, check, load
from guard_contract import Failure


def mutations(row, kind):
    yield row["inputs"][0], "source_sha256", "0"*64
    yield row["inputs"][1], "ir_sha256", "0"*64
    yield row["analysis"]["optimized"], "strong", -1
    yield row["targets"]["modelshield-" + kind], "sha256", "0"*64
    yield row["targets"]["modelshield-" + kind], "dependencies", []
    yield row, "inputs", row["inputs"][:-1]


work = Path(sys.argv[1])
for kind in PROGRAMS:
    data = load(work / (kind + ".json"))[0]
    check(kind, work / kind, data)
    row = deepcopy(data)
    for obj, key, value in mutations(row, kind):
        original, obj[key] = obj[key], value
        try:
            check(kind, work / kind, row)
        except Failure:
            pass
        else:
            raise AssertionError("accepted modified build evidence")
        finally:
            obj[key] = original
print("Both programs rejected all six mutations each")
