"""Run the existing paired workload against a fresh, already audited candidate."""

import argparse
import json
import platform
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from run import ROOT, capture, check, digest, exercise, inspect, verify
from report import analyze
import rollout
import consensus


def image_identity(ref, revision, arch):
    data = inspect(ref)
    check(data["Os"] == "linux" and data["Architecture"] == arch and
          data["Config"]["Labels"]["org.opencontainers.image.revision"] == revision,
          "image architecture or revision mismatch")
    return data["Id"]


def run(gateway, dist, revision, output):
    gateway, dist = gateway.resolve(), dist.resolve()
    check(not output.exists(), "choose a fresh output")
    image = verify(dist, revision)
    check(image["tested"] is True, "untested candidate")
    arch = image["architecture"]
    lock = json.loads((ROOT / "contracts/joint.json").read_bytes())
    expected = lock["gateway_revision"]
    tag = "securellm-gateway:joint-" + secrets.token_hex(8)

    def sources():
        check(capture("git", "-C", gateway, "rev-parse", "HEAD") == expected and
              not capture("git", "-C", gateway, "status", "--porcelain", "--ignored"),
              "gateway checkout drift")
        check(verify(dist, revision) == image, "candidate changed")

    sources()
    subprocess.run(["docker", "build", "--target", "native", "--tag", tag,
                    "--label", "org.opencontainers.image.revision=" + expected, gateway],
                   check=True, timeout=600)
    gateway_id = image_identity(tag, expected, arch)
    # Verify source pins and the installed environment before the long live drill.
    subprocess.run([sys.executable, "-I", ROOT / "tools/inventory.py", gateway, gateway_id],
                   check=True, timeout=90)
    capture("docker", "image", "load", "-i", dist / "runtime.tar")

    def identities():
        sources()
        check(image_identity(image["image_tag"], revision, arch) == image["local_image_id"]
              and image_identity(tag, expected, arch) == gateway_id, "image id changed")

    identities()
    result = dict(
        schema=1, http="v1", host=platform.machine(),
        docker=capture("docker", "version", "--format", "{{.Server.Version}}"),
        compose=capture("docker", "compose", "version", "--short"),
        model_version="v1", threads=2, max_tokens=16, gateway_mode="native",
        gateway_revision=expected, gateway_image=gateway_id,
        modelshield_revision=revision, modelshield_version=image["version"],
        modelshield_image=image["local_image_id"], config_digest=image["config_digest"],
        architecture=arch, runtime_sha256=digest(dist / "runtime.tar"),
        pairs=lock["pairs"], binaryguard="pending",
        harness={name: digest(HERE / name) for name in ("current.py", "run.py", "peer.py", "rollout.py", "consensus.py", "identity.py", "dataplane.py", "workload.py",
                                     "checkpoint.py", "issuer_ha.py", "failover.py")},
    )
    (ROOT / "build").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as work:
        # Pass immutable IDs to both the Compose services and the private clients.
        ref = dict(image, image_tag=image["local_image_id"])
        result.update(exercise(dist, gateway, ref, gateway_id, Path(work), result["pairs"]))
    identities()
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as work:
        result["rollout"] = rollout.exercise(dist, gateway, image["local_image_id"], gateway_id, Path(work))
    identities()
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as work:
        result["consensus"] = consensus.exercise(dist, gateway, image["local_image_id"], gateway_id, Path(work))
    identities()
    print(json.dumps(result["consensus"]["timings_ms"]))
    print(json.dumps(result["rollout"]["timings_ms"]))
    print(json.dumps(analyze(result)))
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("x") as out:
        print(json.dumps(result, indent=2), file=out)
    print("gateway_image=" + gateway_id)
    print("observations_sha256=" + digest(output))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateway", type=Path, required=True)
    parser.add_argument("--dist", type=Path, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    run(args.gateway, args.dist, args.revision, args.output)
