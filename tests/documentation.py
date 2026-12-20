"""Exercise the public quickstart, C++ snippet and local documentation links."""
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import unquote
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
HOMES = ("README.md", "README.zh-CN.md")
GUIDES = ("docs/issuer-recovery.md", "docs/workload-identity.md", "docs/inference-channel.md", "docs/control-identity.md", "docs/consensus.md", "docs/rolling-upgrades.md", "docs/reachability.md", "docs/remediation.md", "docs/supply-chain.md", "docs/joint-release.md", "docs/publisher-trust.md", "docs/README.md", "docs/guide.md", "docs/commands.zh-CN.md")


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


def links(page):
    # These guides use inline links and simple, unique Markdown headings.
    prose = re.sub(r"^```.*?^```", "", read(page), flags=re.M | re.S)
    for link in re.findall(r"\]\(([^)]+)\)", prose):
        if link.startswith("https://"):
            continue
        path, _, anchor = unquote(link).partition("#")
        target = (ROOT / page).parent / path if path else ROOT / page
        target = target.resolve()
        if not target.is_relative_to(ROOT) or not target.is_file():
            raise ValueError(f"{page} has a broken local link {link}")
        if anchor:
            headings = re.findall(r"^#+ (.+)$", read(target), re.M)
            if anchor not in {h.lower().rstrip("?？").replace(" ", "-") for h in headings}:
                raise ValueError(f"{page} has a broken heading link {link}")


def main():
    for page in HOMES + GUIDES:
        links(page)
    for svg in (ROOT / "docs/media").glob("*.svg"):
        ET.parse(svg)
    subprocess.run([sys.executable, "-I", "tools/readme_chart.py", "--check"], cwd=ROOT, check=True)
    snippet, = re.findall(r"^```cpp\n(.*?)^```", read("docs/guide.md"), re.M | re.S)
    subprocess.run(["c++", "-std=c++20", "-Iinclude", "-fsyntax-only", "-x", "c++", "-"],
                   cwd=ROOT, input=snippet, text=True, check=True)
    result = subprocess.check_output(["sh", "examples/quickstart.sh"], cwd=ROOT, text=True)
    for page in HOMES:
        output, = re.findall(r"^```text\n(.*?)^```", read(page), re.M | re.S)
        if not result.endswith(output):
            raise ValueError(f"quickstart output differs from {page}")
    print("Both quickstarts, SDK example, local links, SVGs and timing chart passed")


if __name__ == "__main__":
    main()
