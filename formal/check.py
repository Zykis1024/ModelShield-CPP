"""Run both a bounded safety check and a required counterexample control."""
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

PIN = "b6cd3c359d6b9f5ee8af6699fb8e0e87606cbbff644954fbe79fd8f4b68da6f7"
JAR = Path(sys.argv[1]).resolve()
if hashlib.sha256(JAR.read_bytes()).hexdigest() != PIN:
    raise SystemExit("unexpected TLC jar")
for strict in ("TRUE", "FALSE"):
    with tempfile.TemporaryDirectory() as tmp:
        shutil.copyfile(Path(__file__).with_name("Recovery.tla"), Path(tmp) / "Recovery.tla")
        (Path(tmp) / "Recovery.cfg").write_text(f"""INIT Init
NEXT Next
CONSTANTS MaxEpoch = 3 MaxSeq = 3 Fenced = {strict}
INVARIANTS TypeOK Ordered Fresh
""")
        process = subprocess.run(
            ["java", "-Xmx512m", "-XX:+UseParallelGC", "-cp", str(JAR), "tlc2.TLC",
             "-workers", "1", "-deadlock", "-cleanup", "Recovery"],
            cwd=tmp, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=180)
        text = process.stdout
        if strict == "TRUE":
            ok = process.returncode == 0 and "No error has been found" in text
        else:
            ok = (process.returncode != 0 and "Invariant Fresh is violated" in text
                  and "Install" in text and "BeginRestore" in text and "FinishRestore" in text)
        if not ok:
            raise SystemExit(text[-2200:])
        stats = re.findall(r"[\d,]+ states generated, [\d,]+ distinct states found", text)
        print("Fenced", strict, stats[-1] if stats else "counterexample detected")
