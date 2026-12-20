"""Produce or check an offline Linux candidate. No registry login, push or signing."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SERVER = "bin/modelshield-server"
CLI = "bin/modelshield-cli"


def check(ok, message):
    if not ok:
        raise ValueError(message)


def capture(*cmd):
    return subprocess.check_output(cmd, text=True, cwd=ROOT, timeout=180).strip()


def sha(stream):
    digest = hashlib.sha256()
    for block in iter(lambda: stream.read(1 << 20), b""):
        digest.update(block)
    return digest.hexdigest()


def digest(path):
    with path.open("rb") as stream:
        return sha(stream)


def checksums(path):
    rows = []
    for file in sorted(path.rglob("*")):
        name = file.relative_to(path).as_posix()
        check(not file.is_symlink() and re.fullmatch(r"[a-zA-Z0-9_.+/-]+", name), "unsafe path")
        if not file.is_dir() and name != "SHA256SUMS":
            check(file.is_file(), "unexpected entry")
            rows.append(f"{digest(file)}  {name}\n")
    return "".join(rows)


def verify_image(path, manifest, release):
    # A scratch-based runtime has one layer. Inspect it without extracting paths.
    with tarfile.open(path) as saved:
        entry, = json.load(saved.extractfile("manifest.json"))
        config = saved.extractfile(entry["Config"]).read()
        check("sha256:" + hashlib.sha256(config).hexdigest() == release["config_digest"],
              "image config changed")
        spec = json.loads(config)
        cfg = spec["config"]
        check(spec["os"] == "linux" and spec["architecture"] == manifest["architecture"]
              and cfg["User"] == "10001:10001" and cfg["Entrypoint"] == ["/" + SERVER]
              and cfg["Healthcheck"]["Test"] == ["CMD", "/" + SERVER, "--probe", "ready", "8080"]
              and cfg["Labels"]["org.opencontainers.image.revision"] == manifest["revision"]
              and cfg["Labels"]["org.opencontainers.image.version"] == manifest["version"],
              "wrong runtime identity or configuration")
        layer, = entry["Layers"]
        expected = {r["path"]: (r["bytes"], r["sha256"]) for r in manifest["runtime"]}
        check(len(expected) == len(manifest["runtime"]) and CLI not in expected,
              "invalid runtime inventory")
        actual = {}
        with tarfile.open(fileobj=saved.extractfile(layer), mode="r|*") as filesystem:
            for member in filesystem:
                if member.isdir():
                    continue
                name = member.name
                check(member.isfile() and name in expected and name not in actual
                      and member.uid == 0 and not member.mode & 0o6022, "unexpected runtime file: " + name)
                actual[name] = (member.size, sha(filesystem.extractfile(member)))
        check(actual == expected and actual[SERVER][1] == digest(path.parent / SERVER),
              "runtime differs from release")


def verify(path, revision=None):
    check((path / "SHA256SUMS").read_text() == checksums(path), "checksum or file set changed")
    data = json.loads((path / "artifacts.json").read_text())
    release = json.loads((path / "release.json").read_text())
    check(data["schema"] == 1 and data["binaryguard"] == "pending"
          and data["platform"] == "linux" and data["architecture"] in ("amd64", "arm64")
          and re.fullmatch("[a-f0-9]{40}", data["revision"])
          and (not revision or data["revision"] == revision), "unexpected release identity")
    fields = ("version", "revision", "architecture")
    check(all(data[k] == release[k] for k in fields), "inconsistent release identity")
    programs = data["artifacts"]
    check([(p["path"], p["role"]) for p in programs] == [(CLI, "publisher"), (SERVER, "inference")],
          "unexpected program set")
    for item in programs:
        file = path / item["path"]
        with file.open("rb") as stream:
            elf = stream.read(20)
        check(elf[:6] == b"\x7fELF\x02\x01" and int.from_bytes(elf[18:20], "little")
              == {"arm64": 183, "amd64": 62}[data["architecture"]], "wrong ELF architecture")
        check(all(item[k] == data[k] for k in fields) and item["platform"] == "linux"
              and item["build_id"] and item["bytes"] == file.stat().st_size
              and item["sha256"] == digest(file), "incorrect program metadata")
    expected = {CLI, SERVER, "artifacts.json", "runtime.tar", "compose.yaml", "SHA256SUMS", "release.json", "build-evidence.json"}
    for item in data["runtime"]:
        name = item["path"]
        if name.startswith("licenses/"):
            check(re.fullmatch(r"licenses/[A-Za-z0-9_.+-]+[.]txt", name)
                  and item["sha256"] == digest(path / name), "license changed")
            expected.add(name)
        else:
            check(name == SERVER or re.fullmatch(r"lib(?:64)?/(?:[a-z0-9_-]+/)?[a-zA-Z0-9_.+-]+[.]so[.0-9]*",
                                                  name), "unexpected runtime path")
    if release["tested"]:
        expected.add("acceptance.json")
        report = json.loads((path / "acceptance.json").read_text())
        check(all(report[k] == release[k] for k in ("revision", "architecture", "config_digest")),
              "acceptance refers to another build")
        cases = report["cases"]
        check(set(cases) == {"valid", "bad_signature", "wrong_pin", "key_permissions"},
              "missing acceptance case")
        for case, row in cases.items():
            ok = case == "valid"
            check(row["exit"] == 0 and row["live"] == [200, {"status": "live"}]
                  and row["ready"] == row["http"] == (200 if ok else 503)
                  and row["state"] == dict(status="ready" if ok else "failed", busy=False,
                                            attempts=int(ok), loads=int(ok))
                  and (re.fullmatch("[a-f0-9]{64}", row["result"]) if ok else row["result"] == "model_not_ready"),
                  "failed acceptance case")
    check({f.relative_to(path).as_posix() for f in path.rglob("*") if f.is_file()} == expected,
          "unexpected delivery file")
    verify_image(path / "runtime.tar", data, release)
    return release


def build(dest, jobs, smoke):
    check(not dest.exists(), "choose a new output directory")
    check(not capture("git", "status", "--porcelain"), "build from a clean checkout")
    revision = capture("git", "rev-parse", "HEAD")
    version = re.search(r"project\(ModelShield VERSION ([0-9.]+)", (ROOT / "CMakeLists.txt").read_text())[1]
    archive = ROOT / "build/downloads/llama.tar.gz"
    lock = json.loads((ROOT / "inference/lock.json").read_text())
    check(digest(archive) == lock["llama_cpp"]["sha256"], "llama.cpp archive mismatch")
    name = f"modelshield:{version}-{revision[:12]}"
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        work = Path(tmp)
        context = work / "context"
        # Copy only tracked build inputs and the verified archive, never the workspace.
        for file in capture("git", "ls-files", "Dockerfile", ".dockerignore", "CMakeLists.txt",
                            "LICENSE", "THIRD_PARTY.md",
                            "deploy/*.lock", "deploy/fetch.sh", "deploy/stage.py", "deploy/runtime.json", "tools/elf_facts.py", "apps", "include", "src", "server", "inference").splitlines():
            check(not (ROOT / file).is_symlink(), "symlink in build inputs")
            (context / file).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / file, context / file)
        (context / "build/downloads").mkdir(parents=True)
        shutil.copyfile(archive, context / "build/downloads/llama.tar.gz")
        # Exactly one compiler invocation graph. Assemble the scratch image from
        # that container's staged tree, even if BuildKit evicts all cached stages.
        build = ["docker", "build", "--no-cache", "--provenance=false", "--build-arg", "REVISION=" + revision,
                 "--build-arg", "VERSION=" + version]
        subprocess.run([*build, "--target", "candidate", "--tag", name + "-builder",
                        "--build-arg", f"JOBS={jobs}", context], check=True)
        out = work / "release"
        runtime = work / "runtime"
        runtime.mkdir()
        container = capture("docker", "create", name + "-builder", "/bin/true")
        try:
            capture("docker", "cp", container + ":/dist", out)
            capture("docker", "cp", container + ":/rootfs", runtime / "rootfs")
        finally:
            capture("docker", "rm", container)
        stage = "FROM scratch AS runtime"
        template = (context / "Dockerfile").read_text().split(stage)
        copy = "COPY --from=candidate /rootfs/ /"
        check(len(template) == 2 and template[1].count(copy) == 1, "runtime recipe changed")
        (runtime / "Dockerfile").write_text(stage + template[1].replace(copy, "COPY rootfs/ /"))
        subprocess.run([*build, "--tag", name, runtime], check=True)
        image, = json.loads(capture("docker", "image", "inspect", name))
        saved = out / "runtime.tar"
        capture("docker", "image", "save", "-o", saved, name)
        with tarfile.open(saved) as tar:
            entry, = json.load(tar.extractfile("manifest.json"))
            config = "sha256:" + sha(tar.extractfile(entry["Config"]))
        release = dict(tested=False, version=version, revision=revision, architecture=image["Architecture"],
                       config_digest=config, image_tag=name, local_image_id=image["Id"])
        (out / "release.json").write_text(json.dumps(release, indent=2) + "\n")
        shutil.copyfile(ROOT / "deploy/compose.yaml", out / "compose.yaml")
        (out / "SHA256SUMS").write_text(checksums(out))
        verify(out, revision)
        if smoke:
            # Load the saved image before exercising the exact delivery tag.
            capture("docker", "image", "load", "--input", saved)
            subprocess.run([sys.executable, "-I", ROOT / "tests/container.py", out], check=True)
            release["tested"] = True
            (out / "release.json").write_text(json.dumps(release, indent=2) + "\n")
            (out / "SHA256SUMS").write_text(checksums(out))
            verify(out, revision)
        check(revision == capture("git", "rev-parse", "HEAD")
              and not capture("git", "status", "--porcelain", "--untracked-files=no"),
              "source changed during build")
        out.rename(dest)
    return release


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "dist")
    parser.add_argument("--jobs", type=int, default=2, choices=range(1, 33))
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--verify", type=Path, help="offline check of a candidate directory")
    group.add_argument("--smoke", action="store_true", help="also run isolated real-model Compose tests")
    args = parser.parse_args()
    result = verify(args.verify) if args.verify else build(args.output.absolute(), args.jobs, args.smoke)
    print(json.dumps(result, indent=2))
