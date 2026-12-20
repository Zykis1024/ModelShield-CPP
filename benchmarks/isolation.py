"""Local comparison. Requires a verified baseline and a locally built, tested candidate."""
import argparse
from datetime import datetime
import json
import os
from pathlib import Path
import secrets
from statistics import median
import subprocess
import sys
import tempfile
import tarfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))
from container import PEER
from release import capture, check, digest, sha, verify

# One initial request in PEER, then another warmup and 10 sequential timed requests.
MEASURE = PEER + """
times = []
for i in range(11):
    start = time.perf_counter_ns()
    code, answer = request("/v1/chat/completions", body)
    elapsed = time.perf_counter_ns() - start
    if code != 200 or hashlib.sha256(answer["choices"][0]["message"]["content"].encode()).hexdigest() != result:
        raise ValueError("response drift")
    if i:
        times.append(elapsed)
print(json.dumps(times))
"""


def image(folder):
    record = verify(folder)
    check(record["tested"] is True, "untested input")
    meta, = json.loads(capture("docker", "image", "inspect", record["image_tag"]))
    check(meta["Architecture"] == record["architecture"], "architecture")
    # Docker Desktop may identify a loaded image by the manifest instead of the config.
    with tempfile.TemporaryDirectory() as scratch:
        saved = Path(scratch) / "check.tar"
        capture("docker", "image", "save", "-o", saved, meta["Id"])
        with tarfile.open(saved) as package:
            entry, = json.load(package.extractfile("manifest.json"))
            check("sha256:" + sha(package.extractfile(entry["Config"])) == record["config_digest"],
                  "wrong image config")
    return record, meta["Id"]


def trial(compose, image_id, env, peer):
    project = "isolation" + secrets.token_hex(6)

    def run(*args):
        return subprocess.check_output(["docker", "compose", "-p", project, "-f", compose, *args],
                                       env=dict(env, MS_IMAGE=image_id), text=True, timeout=120).strip()

    try:
        run("up", "-d", "--no-build")
        cid = run("ps", "-aq", "modelshield")
        container, = json.loads(capture("docker", "inspect", cid))
        network, = container["NetworkSettings"]["Networks"]
        check(container["Image"] == image_id and not container["HostConfig"]["PortBindings"]
              and json.loads(capture("docker", "network", "inspect", network))[0]["Internal"], "exposure")
        response, samples = capture(*peer, "--network", network, env["TOOL"], "python3",
                                    "-I", "-c", MEASURE).splitlines()
        ready, = [line.split(" ", 1)[0] for line in capture("docker", "logs", "--timestamps", cid).splitlines()
                  if '"event":"state"' in line and '"status":"ready"' in line]
        start = datetime.fromisoformat(container["State"]["StartedAt"].replace("Z", "+00:00"))
        stop = datetime.fromisoformat(ready.replace("Z", "+00:00"))
        values = json.loads(samples)
        check(len(values) == 10 and min(values) > 0 and stop > start, "invalid timing")
        return dict(ready_ms=round((stop - start).total_seconds()*1000, 3),
                    request_ns=values, response=json.loads(response)["result"])
    finally:
        run("down", "--timeout", "45")


def experiment(old, new, work):
    baseline, first = image(old)
    candidate, second = image(new)
    check(first != second and baseline["architecture"] == candidate["architecture"], "invalid pair")
    check(os.getuid() > 0, "non-root required")
    lock = json.loads((ROOT / "inference/lock.json").read_bytes())["model"]
    weights = ROOT / "models" / lock["filename"]
    check(digest(weights) == lock["sha256"], "unexpected weights")
    tool = candidate["image_tag"] + "-builder"
    peer = ["docker", "run", "--rm", "--read-only", "--user", f"{os.getuid()}:{os.getgid()}",
            "--cap-drop=ALL", "--security-opt=no-new-privileges"]

    def cli(*args):
        return json.loads(capture(*peer, "--network=none", "-v", f"{work}:/work",
                                  "-v", f"{weights}:/weights:ro", tool, "/dist/bin/modelshield-cli", *args))

    cli("keygen", "/work/keys")
    cli("data-keygen", "/work/data.key")
    sealed = cli("pack-sealed", "/weights", "/work/pkg", "demo", "v1",
                 "/work/keys/publisher.pem", "/work/data.key")
    (work / "keys/publisher.pem").unlink()
    env = dict(os.environ, MS_MODEL_ID="demo", MS_MODEL_VERSION="v1", MS_UID=str(os.getuid()),
               MS_GID=str(os.getgid()), MS_DATA_KEY=str(work / "data.key"), TOOL=tool,
               MS_PACKAGE=str(work / "pkg"), MS_PUBLIC_KEY=str(work / "keys/publisher.pub.pem"),
               MS_PAYLOAD_SHA256=sealed["sha256"])
    rows = []
    for name in "ABBABAAB":
        # Same Compose envelope and two CPU quota on both sides.
        row = trial(new / "compose.yaml", first if name == "A" else second, env, peer)
        rows.append(dict(side=name, **row))
    check(len({r["response"] for r in rows}) == 1, "different outputs")
    summary = {}
    for side, record in (("A", baseline), ("B", candidate)):
        series = [r for r in rows if r["side"] == side]
        values = sorted(t for r in series for t in r["request_ns"])
        summary[side] = dict(revision=record["revision"], config=record["config_digest"],
                             ready_ms=median(r["ready_ms"] for r in series),
                             p50_ms=median(values)/1e6, p95_ms=values[37]/1e6,
                             serial_rps=round(len(values)*1e9/sum(values), 4))
    return dict(architecture=candidate["architecture"], model_sha256=lock["sha256"],
                compose_sha256=digest(new / "compose.yaml"), summary=summary, trials=rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as folder:
        result = experiment(args.baseline.resolve(), args.candidate.resolve(), Path(folder))
    with args.output.open("x") as out:
        print(json.dumps(result, indent=2), file=out)
    print(json.dumps(result["summary"]))
