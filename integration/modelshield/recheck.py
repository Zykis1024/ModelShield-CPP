"""Re-run the Phase 10 workload only on the original, already loaded images."""
import argparse
import json
import platform
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from run import ROOT, capture, check, digest, exercise, inspect, verify
from report import analyze


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateway", type=Path, required=True)
    parser.add_argument("--dist", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    gateway, dist = args.gateway.resolve(), args.dist.resolve()
    reference = ROOT / "experiments/phase-10"
    historical = json.loads((reference / "joint.json").read_bytes())
    baseline = json.loads((reference / "arm64.json").read_bytes())
    check(not args.output.exists(), "choose a new output")
    check(digest(reference / "joint.json") == baseline["joint"]["observations_sha256"],
          "unexpected baseline")
    revision = historical["gateway_revision"]
    tag = "securellm-gateway:modelshield-" + revision[:12]

    def identities():
        image = verify(dist, baseline["revision"])
        check(image["tested"] is True and image["architecture"] == "arm64"
              and image["config_digest"] == baseline["config_digest"]
              and digest(dist / "SHA256SUMS") == baseline["checksums_sha256"],
              "different candidate")
        check(capture("git", "-C", gateway, "rev-parse", "HEAD") == revision
              and not capture("git", "-C", gateway, "status", "--porcelain"), "gateway drift")
        for name, expected, rev in (
            (tag, historical["gateway_image"], revision),
            (image["image_tag"], historical["modelshield_image"], image["revision"]),
        ):
            current = inspect(name)
            check(current["Id"] == expected and current["Architecture"] == "arm64"
                  and current["Config"]["Labels"]["org.opencontainers.image.revision"] == rev,
                  "image drift")
        check(image["local_image_id"] == historical["modelshield_image"], "candidate mismatch")
        return image

    image = identities()
    result = dict(
        schema=1, http="v1", host=platform.machine(),
        docker=capture("docker", "version", "--format", "{{.Server.Version}}"),
        compose=capture("docker", "compose", "version", "--short"),
        model_version="v1", threads=2, max_tokens=16, gateway_mode="native",
        gateway_revision=revision, gateway_image=inspect(tag)["Id"],
        modelshield_revision=image["revision"], modelshield_version=image["version"],
        modelshield_image=inspect(image["image_tag"])["Id"], config_digest=image["config_digest"],
        architecture=image["architecture"], runtime_sha256=digest(dist / "runtime.tar"),
        pairs=60, binaryguard="pending",
        harness={name: digest(HERE / name) for name in ("recheck.py", "run.py", "peer.py")},
    )
    (ROOT / "build").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as work:
        result.update(exercise(dist, gateway, image, tag, Path(work), result["pairs"]))
    check(identities() == image, "delivery drift")
    summary = analyze(result)
    with args.output.open("x") as output:
        print(json.dumps(result, indent=2), file=output)
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
