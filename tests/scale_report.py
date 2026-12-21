"""Replay pinned scale observations without executable model inputs."""
import json
import math
from pathlib import Path
import re
from statistics import median

ROOT = Path(__file__).resolve().parents[1]
lock = json.loads((ROOT / "benchmarks/scale-lock.json").read_text())


def positive(n):
    return type(n) in (float, int) and math.isfinite(n) and n > 0


def verify(row, model):
    spec = lock[model]
    size = row["plaintext_bytes"]
    assert row["model"] == model and type(size) is int and size > 0
    assert row["gguf_sha256"] == spec["sha256"] and size == spec["bytes"]
    assert row["cap_mib"] == (size + 1048575) // 1048576
    assert row["rejection"] == "plaintext_limit" and row["sealed_bytes"] > size
    assert positive(row["pack_ms"]) and re.fullmatch("[0-9a-f]{64}", row["answer_sha256"])
    assert set(row["runs"]) == {"sealed", "handle"}
    for mode, group in row["runs"].items():
        assert len(group) == 2
        for run in group:
            assert positive(run["load_ms"]) and positive(run["peak_rss_mib"])
            if mode == "sealed":
                assert all(positive(run[k]) for k in ("engine_ms", "verify_decrypt_ms"))
            assert len(run["samples"]) == 2
            assert all(len(s) == 3 and all(map(positive, s)) for s in run["samples"])
    return [round(median(r[k] for r in row["runs"]["sealed"]), 2)
            for k in ("load_ms", "peak_rss_mib")]


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("run with assertions enabled")
    for name in lock:
        data = json.loads((ROOT / f"experiments/scale/{name}.json").read_text())
        print(name, *verify(data, name))
        for mutation in (dict(cap_mib=0), dict(gguf_sha256="0"*64), dict(runs={}), dict(pack_ms=-1)):
            try:
                verify({**data, **mutation}, name)
            except AssertionError:
                continue
            raise RuntimeError("invalid observation accepted")
