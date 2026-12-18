"""Exercise SDK failures using throwaway keys and a non-model fixture."""
import json
from pathlib import Path
import resource
import signal
import subprocess
import sys
import tempfile

cli, probe, infer, scenario = sys.argv[1:]


def call(*args):
    return json.loads(subprocess.check_output([cli, *args], timeout=20))


def limit():
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    resource.setrlimit(resource.RLIMIT_FSIZE, (1024, 1024))


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    scratch = root / "scratch"
    scratch.mkdir(mode=0o700)
    keys, other, key, wrong = [root / name for name in ("keys", "other", "data.key", "wrong.key")]
    source, package = root / "input", root / "package"
    source.write_bytes(b"x" * 131075)
    call("keygen", keys)
    call("keygen", other)
    call("data-keygen", key)
    call("data-keygen", wrong)
    public = keys / "publisher.pub.pem"
    private = keys / "publisher.pem"
    call("pack-sealed", source, package, "demo", "v1", private, key)
    payload = package / "weights.bin"
    sig = package / "manifest.sig"

    def reject(code, calls=0, pub=public, data=key, preexec=None):
        p = subprocess.run([probe, "reject", package, pub, data, scratch], text=True,
                           capture_output=True, timeout=30, preexec_fn=preexec)
        rows = [line.split()[:3] for line in p.stdout.splitlines()]
        if p.returncode or rows != [[code, str(calls), "0"]] * 3 or list(scratch.iterdir()):
            raise RuntimeError((code, p.returncode, rows, p.stderr[-200:]))

    if scenario == "auth":
        reject("signature_invalid", pub=other / "publisher.pub.pem")
        reject("authentication_failed", data=wrong)
        sig.write_bytes(bytes(64))
        reject("signature_invalid")
    elif scenario == "integrity":
        content = payload.read_bytes()
        for pos in (24, 65583, len(content) - 1):
            payload.write_bytes(content[:pos] + bytes([content[pos] ^ 1]) + content[pos+1:])
            reject("authentication_failed")
        payload.write_bytes(content[:-1])
        reject("size_mismatch")
        # Same release, data key and length, fresh stream header. All tags are valid
        # but the authenticated manifest belongs to the original ciphertext.
        call("pack-sealed", source, root / "second", "demo", "v1", private, key)
        payload.write_bytes((root / "second/weights.bin").read_bytes())
        reject("digest_mismatch")
    elif scenario == "failure":
        reject("write_failed", preexec=limit)
        reject("model_load_failed", calls=1)
    elif scenario == "cli":
        options = ["--public-key", public, "--data-key", key, "--model-id", "demo",
                   "--model-version", "v1", "--scratch", scratch]
        for args, code in [(["--loader", "sealed"], "missing_load_policy"),
                           (options, "invalid_options"),
                           (["--loader", "sealed", *options, "--loader", "path"], "duplicate_option"),
                           (["--loader", "sealed", *options, "--payload-sha256", "0"*64], "payload_pin_mismatch"),
                           (["--loader", "sealed", *options], "model_load_failed")]:
            p = subprocess.run([infer, package, "--prompt", "private", *args],
                               text=True, capture_output=True, timeout=15)
            if p.returncode != 1 or p.stdout or p.stderr.strip() != code:
                raise RuntimeError((code, p.returncode, p.stderr[-200:]))
    else:
        raise ValueError(scenario)
