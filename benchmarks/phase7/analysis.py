"""Pure analysis of one run. Percentiles use the nearest rank when n is sufficient."""
import itertools
import math
from statistics import median

MODES = ("raw", "sealed", "http")
LEVELS = (1, 2, 4, 8)


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def distribution(values):
    values = sorted(values)
    n = len(values)
    require(n and all(math.isfinite(x) and x >= 0 for x in values), "invalid samples")
    result = dict(n=n, minimum=values[0], p50=round(median(values), 4), maximum=values[-1])
    for p, minimum in ((95, 20), (99, 100)):
        result[f"p{p}"] = values[(n*p+99)//100-1] if n >= minimum else None
    return result


def stats(rows, metrics):
    return {key: distribution(row[key] for row in rows) for key in metrics}


def paired(starts):
    # Match complete pairs. Never compare independently sorted startup samples.
    values = {mode: {r["trial"]: r["ready_ms"] for r in starts if r["mode"] == mode}
              for mode in MODES}
    raw, sealed = values["raw"], values["sealed"]
    require(raw.keys() == sealed.keys() == values["http"].keys(), "unpaired startup samples")
    delta = [sealed[k]-raw[k] for k in raw]
    pct = [100*(sealed[k]/raw[k]-1) for k in raw]
    return {"median_delta_ms": round(median(delta), 4), "median_increase_pct": round(median(pct), 2),
            "pairs": [round(v, 4) for v in delta]}


def trend(rows, field):
    # Median of pairwise slopes on up to 20 chronological block medians.
    n = len(rows)
    size = max(1, n//20)
    points = [(i, median(r[field] for r in rows[i:i+size])) for i in range(0, n-size+1, size)]
    slopes = [(y2-y1)*1000/(x2-x1) for (x1, y1), (x2, y2) in itertools.combinations(points, 2)]
    return dict(block=size, first=points[0][1], last=points[-1][1],
                delta=round(points[-1][1]-points[0][1], 4),
                slope_per_1000=round(median(slopes), 4) if slopes else None,
                maximum=max(row[field] for row in rows))


def pressure(bursts, level, waves):
    group = [b for b in bursts if b["concurrency"] == level]
    require(sorted(b["wave"] for b in group) == list(range(waves)), "missing burst")
    success, busy = [], []
    for batch in group:
        require(len(batch["rows"]) == level and batch["wall_ms"] > 0, "invalid burst")
        require(any(r["code"] == 200 for r in batch["rows"]), "no successful request")
        for row in batch["rows"]:
            if row["code"] == 200:
                success.append(row["ms"])
            else:
                require(row["code"] == 503 and row["error"] == "model_busy", "unexpected error")
                busy.append(row["ms"])
    total = level*waves
    duration = sum(b["wall_ms"] for b in group)
    return dict(total=total, success=len(success), busy=len(busy), busy_pct=round(len(busy)*100/total, 3),
                successful_rps=round(1000*len(success)/duration, 3), success_ms=distribution(success),
                busy_ms=distribution(busy) if busy else None)


def summarize(data):
    env, starts, soak = data["env"], data["starts"], data["soak"]
    require(env["profile"] in ("full", "smoke"), "invalid workload")
    full = env["profile"] == "full"
    require(env["soak"] >= 100 if full else env["soak"] == 5, "invalid soak length")
    rounds = env["rounds"]
    require((rounds, env["warmups"], env["samples"], env["waves"]) ==
            ((6, 3, 30, 20) if full else (1, 1, 2, 1)), "unexpected workload")
    require(len(starts) == 3*rounds and len(soak) == env["soak"] and len(soak) > 0,
            "incomplete run")
    require([r["index"] for r in soak] == list(range(len(soak))) and
            all(a["elapsed_ms"] < b["elapsed_ms"] for a, b in zip(soak, soak[1:])), "unordered soak")
    require(data["invalid"] == {"status": 503, "engine_calls": 0, "attempts": 0}, "invalid release")
    require(len(data["latency"]) == 3*(rounds-1+env["samples"]) and
            len(data["bursts"]) == len(LEVELS)*env["waves"] and
            len(data["lengths"]) == 3*(12 if full else 1) and
            len(data["recovery"]) == (10 if full else 2), "unexpected record count")
    comparable = data["latency"] + data["recovery"] + soak
    comparable += [r for b in data["bursts"] for r in b["rows"] if r["code"] == 200]
    answers = {r["answer"] for r in comparable}
    require(len(answers) == 1 and len(next(iter(answers))) == 64, "output mismatch")
    result = dict(version=data["version"], env=env, answer_sha256=answers.pop(),
                  pack_ms=data["pack_ms"], paired=paired(starts), paths={}, inputs={},
                  pressure={}, recovery={}, invalid=data["invalid"], final=data["final"])
    metrics = ["engine_ms", "ttft_ms", "tokens_s"]
    for mode in MODES:
        start = [r for r in starts if r["mode"] == mode]
        require(sorted(r["trial"] for r in start) == list(range(rounds)), "missing start")
        early = [(r["trial"], r["index"]) for r in data["latency"]
                 if r["mode"] == mode and r["trial"] != rounds-1]
        require(sorted(early) == [(i, 0) for i in range(rounds-1)], "missing initial request")
        rows = [r for r in data["latency"] if r["mode"] == mode and r["trial"] == rounds-1]
        require([r["index"] for r in rows] == list(range(env["samples"])), "missing hot sample")
        timing = ["ready_ms", "engine_ms", "peak_mib"]
        if mode != "raw":
            timing += ["manifest_ms", "stream_ms", "verify_decrypt_ms"]
        result["paths"][mode] = dict(startup=stats(start, timing),
                                     hot=stats(rows, metrics + (["ms"] if mode == "http" else [])))
    for tokens in (16, 80, 208):
        rows = [r for r in data["lengths"] if r["tokens"] == tokens]
        hashes = {r["answer"] for r in rows}
        require(len(rows) == (12 if full else 1) and len(hashes) == 1, "input sweep mismatch")
        if tokens == 16:
            require(hashes == {result["answer_sha256"]}, "short input changed")
        result["inputs"][str(tokens)] = stats(rows, metrics + ["ms"])
    for level in LEVELS:
        result["pressure"][str(level)] = pressure(data["bursts"], level, env["waves"])
    for kind in ("timeout", "disconnect"):
        rows = [r for r in data["recovery"] if r["kind"] == kind]
        require(len(rows) == (5 if full else 1), "incomplete fault test")
        result["recovery"][kind] = stats(rows, ["occupied_ms", "idle_ms", "next_ms"])
    attempts = (env["warmups"] + env["samples"] + 3 + len(data["lengths"]) +
                sum(v["success"] for v in result["pressure"].values()) + 2*len(data["recovery"]) + len(soak))
    require(data["final"] == dict(attempts=attempts, busy=False, loads=1, status="ready"),
            "admission accounting mismatch")
    result["soak"] = dict(duration_s=round(soak[-1]["elapsed_ms"]/1000, 3),
                          latency=distribution(r["ms"] for r in soak), rss_kib=trend(soak, "rss_kib"),
                          fds=trend(soak, "fds"), latency_trend=trend(soak, "ms"),
                          peak_mib=round(max(r["peak_kib"] for r in soak)/1024, 3))
    return result


def gate(current, baseline=None):
    """Conservative triage on comparable full runs, not a cross-host SLA."""
    failures = []
    if current["env"]["profile"] != "full":
        require(baseline is None, "smoke runs cannot qualify a baseline")
        return failures
    if current["soak"]["fds"]["delta"] > 0:
        failures.append("descriptor count increased")
    if current["soak"]["rss_kib"]["delta"] > 32*1024:
        failures.append("resident memory increased by more than 32 MiB")
    if current["pressure"]["1"]["busy"]:
        failures.append("busy with one client")
    if baseline is None:
        return failures
    require(baseline["env"] == current["env"], "incomparable hardware, toolchain or workload")
    if current["answer_sha256"] != baseline["answer_sha256"]:
        failures.append("answer digest changed")
    for mode in MODES:
        new, old = current["paths"][mode], baseline["paths"][mode]
        for phase, metric in (("startup", "ready_ms"), ("hot", "engine_ms"), ("hot", "ttft_ms")):
            if new[phase][metric]["p50"] > old[phase][metric]["p50"]*1.25:
                failures.append(f"{mode} {phase} {metric} median increased over 25%")
    if (current["recovery"]["disconnect"]["idle_ms"]["p50"] >
            max(100, baseline["recovery"]["disconnect"]["idle_ms"]["p50"]*2)):
        failures.append("disconnect recovery regressed")
    if current["soak"]["latency"]["p95"] > baseline["soak"]["latency"]["p95"]*1.30:
        failures.append("HTTP soak p95 increased over 30%")
    return failures
