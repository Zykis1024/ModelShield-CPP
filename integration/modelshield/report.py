"""Recompute a paired gateway comparison from sanitized per-request evidence."""

import json
import math
import re
import sys
from collections import Counter
from pathlib import Path
from statistics import median


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def distribution(xs):
    return {
        "p50": round(median(xs), 4),
        "p95": sorted(xs)[math.ceil(0.95 * len(xs)) - 1] if len(xs) >= 20 else None,
        "max": max(xs),
    }


def analyze(data):
    n = data["pairs"]
    require(data["schema"] == 1 and 1 <= n <= 84 and data["http"] == "v1", "workload")
    for field in ("modelshield_revision", "gateway_revision"):
        require(re.fullmatch("[0-9a-f]{40}", data[field]), "revision")
    good, bad = data["valid"], data["invalid"]
    require(
        good["final"]
        == {"status": "ready", "busy": False, "loads": 1, "attempts": 9 + 2 * n}
        and good["generated"] == 7 + 2 * n
        and good["gateway_calls"] == 8 + n,
        "valid accounting",
    )
    require(
        bad["final"] == {"status": "failed", "busy": False, "loads": 0, "attempts": 0}
        and bad["generated"] == 0
        and bad["gateway_calls"] == 1,
        "refusal accounting",
    )
    rows = good["requests"]
    cases = [
        ("unauthorized", 401),
        ("input_blocked", 403),
        ("stream", 422),
        ("context", 422),
        ("stop", 200),
        ("mask", 200),
        ("busy", 503),
        ("recovered", 200),
    ]
    require(
        [(r["case"], r["status"]) for r in rows[:8]] == cases
        and rows[4]["finish"] == "stop"
        and rows[6]["error"] == "model_busy",
        "controls",
    )
    (rejected,) = bad["requests"]
    require(
        (rejected["case"], rejected["status"], rejected["error"])
        == ("bad_signature", 503, "model_not_ready"),
        "signature refusal",
    )
    ids = [r["request_id"] for r in rows + [rejected]]
    ids.extend(
        [good["disconnect"]["request_id"], good["mock_control"], bad["mock_control"]]
    )
    require(len(set(ids)) == len(ids) and all(ids), "correlation")
    for scenario in (good, bad):
        outcomes = Counter(
            r.get("finish", r.get("error"))
            for r in scenario["requests"]
            if "upstream_ms" in r
        )
        if scenario is good:
            outcomes["client_disconnected"] += 1
        require(
            outcomes
            == Counter({key: v for key, v in scenario["counters"].items() if v})
            and sum(outcomes.values()) == scenario["gateway_calls"],
            "metric mismatch",
        )
    require(len(rows) == 12 + 2 * n, "incomplete workload")
    direct, gateway, deltas, pct = [], [], [], []
    for i in range(-2, n):
        offset = 12 + 2 * i
        first, second = rows[offset : offset + 2]
        a, b = (first, second) if i % 2 == 0 else (second, first)
        label = f"pair-{i}" if i >= 0 else f"warmup{i}"
        require(
            (a["via"], b["via"]) == ("direct", "gateway")
            and a["case"] == b["case"] == label,
            "order mismatch",
        )
        require(
            a["digest"] == b["digest"] == rows[7]["digest"]
            and a["finish"] == b["finish"] == "length"
            and a["status"] == b["status"] == 200,
            "output mismatch",
        )
        require(
            all(
                math.isfinite(t) and t > 0 for t in [a["ms"], b["ms"], b["upstream_ms"]]
            ),
            "invalid time",
        )
        if i >= 0:
            direct.append(a["ms"])
            gateway.append(b["ms"])
            deltas.append(b["ms"] - a["ms"])
            pct.append(deltas[-1] * 100 / a["ms"])
    return {
        "pairs": n,
        "direct_ms": distribution(direct),
        "gateway_ms": distribution(gateway),
        "paired_median_ms": round(median(deltas), 4),
        "paired_median_pct": round(median(pct), 3),
        "direct_first_delta_ms": round(median(deltas[::2]), 4),
        "gateway_first_delta_ms": round(median(deltas[1::2]), 4) if n > 1 else None,
        "paired_mad_ms": round(median(abs(x - median(deltas)) for x in deltas), 4),
    }


if __name__ == "__main__":
    print(json.dumps(analyze(json.loads(Path(sys.argv[1]).read_text())), indent=2))
