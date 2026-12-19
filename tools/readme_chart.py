"""Rebuild the README comparison from the archived CPU experiment."""
import argparse
import json
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "experiments/phase-7/summary.json"
OUTPUT = ROOT / "docs/media/timings.svg"


def chart(data):
    parts = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="1100" height="330" viewBox="0 0 1100 330" role="img">',
        '<title>Median startup and warm engine generation time in milliseconds</title>',
        '<rect width="1100" height="330" rx="16" fill="#f3f7fa"/>',
        '<g font-family="Arial, Helvetica, sans-serif" fill="#102b41">',
    ]

    def label(x, y, text, size=18, weight=400):
        parts.append(f'<text x="{x}" y="{y}" font-size="{size}" font-weight="{weight}">{escape(text)}</text>')

    label(28, 44, "P50 (ms)", 23, 700)
    label(28, 77, data["env"]["cpu"])
    rows = [("raw", "Raw GGUF", "#537293"), ("sealed", "Sealed SDK", "#007969"),
            ("http", "Sealed HTTP", "#007969")]
    for i, (_, name, _) in enumerate(rows):
        label(28, 131 + 57 * i, name, 19, 700)
    for x, heading, phase, metric in [(210, "Startup to ready", "startup", "ready_ms"),
                                      (670, "Warm engine generation", "hot", "engine_ms")]:
        series = [data["paths"][key][phase][metric] for key, _, _ in rows]
        n, = {item["n"] for item in series}
        maximum = max(item["p50"] for item in series)
        label(x, 44, heading, 23, 700)
        label(x, 77, f"n = {n} per path")
        for i, (item, (_, _, color)) in enumerate(zip(series, rows)):
            value = item["p50"]
            width = 298 * value / maximum
            y = 109 + i * 57
            parts.append(f'<rect x="{x}" y="{y}" width="{width:.2f}" height="30" rx="4" fill="{color}"/>')
            label(x + 316, y + 22, f"{value:,.2f}", 18, 700)
    label(28, 302, data["version"] + "   /   Independent scales starting at zero. Engine time excludes HTTP overhead.", 17)
    return "\n".join(parts + ["</g>", "</svg>", ""])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    rendered = chart(json.loads(DATA.read_bytes())).encode()
    if args.check:
        if OUTPUT.read_bytes() != rendered:
            raise SystemExit("Run python3 -I tools/readme_chart.py to update the chart")
    else:
        OUTPUT.write_bytes(rendered)
