"""Run the loopback server with an ephemeral, sealed copy of the pinned local GGUF."""
import argparse
import json
from pathlib import Path
import signal
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build/inference"
WEIGHTS = ROOT / "models" / json.loads((ROOT / "inference/lock.json").read_text())["model"]["filename"]


def serve(root, port):
    cli = BUILD / "modelshield-cli"
    keys, key, package, scratch = [root / name for name in ("publisher", "data.key", "demo", "scratch")]
    scratch.mkdir(mode=0o700)

    def prepare(*args):
        return json.loads(subprocess.check_output([cli, *args], timeout=180))

    prepare("keygen", keys)
    prepare("data-keygen", key)
    private = keys / "publisher.pem"
    manifest = prepare("pack-sealed", WEIGHTS, package, "demo", "v1", private, key)
    private.unlink()
    command = [BUILD / "modelshield-server", package, "--public-key", keys / "publisher.pub.pem",
               "--data-key", key, "--scratch", scratch, "--model-id", "demo", "--model-version", "v1",
               "--payload-sha256", manifest["sha256"], "--port", str(port)]
    with subprocess.Popen(command) as server:
        def stop(*_):
            if server.poll() is None:
                server.terminate()

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        try:
            return server.wait()
        finally:
            stop()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error("expected port 0..65535")
    subprocess.run([sys.executable, "-I", ROOT / "tools/prepare_inference.py", "--check", "--model"],
                   check=True, stdout=subprocess.DEVNULL)
    with tempfile.TemporaryDirectory(prefix="modelshield-local-") as directory:
        sys.exit(serve(Path(directory), args.port))
