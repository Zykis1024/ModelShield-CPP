"""Extract only exact Debian stable source-version dispositions from local tracker pages."""
from datetime import date
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from guard_contract import ROOT, fields, hex_id, load, require

PATH = ROOT / "contracts/vex/debian.json"
TRACKED = {"CVE-2026-102010", "CVE-2026-146837", "CVE-2026-146838", "CVE-2026-95619"}


class Table(HTMLParser):
    def __init__(self):
        super().__init__()
        self.rows = []
        self.heading = []
        self.active = None
        self.cells = []

    def handle_starttag(self, tag, attrs):
        if tag == "tr":
            self.cells = []
        if tag in ("td", "h1"):
            self.active = tag
            self.text = ""

    def handle_data(self, data):
        if self.active:
            self.text += data

    def handle_endtag(self, tag):
        if tag == self.active:
            (self.heading if tag == "h1" else self.cells).append(self.text.strip())
            self.active = None
        if tag == "tr":
            self.rows.append(self.cells)


def extract(raw, advisory, source, version):
    require(len(raw) <= 512 * 1024, "vendor_size")
    page = Table()
    page.feed(raw.decode("utf-8"))
    page.close()
    require(page.heading == [advisory], "vendor_identity")
    package, matches = "", []
    for row in page.rows:
        if len(row) != 4:
            package = ""
            continue
        label, suite, candidate, state = row
        if label:
            package = label.removesuffix(" (PTS)")
        if package == source and suite in ("trixie", "trixie (security)") and candidate == version:
            matches.append(state)
    require(len(matches) == 1 and matches[0] in {"fixed", "vulnerable"}, "vendor_scope")
    return dict(source=source, version=version, status=matches[0],
                page_sha256=hashlib.sha256(raw).hexdigest())


def check_review(review, snapshot):
    fields(snapshot, ("suite", "observed", "rows"))
    require(snapshot["suite"] == "trixie" and date.fromisoformat(review["reviewed"]) <=
            date.fromisoformat(snapshot["observed"]) < date.fromisoformat(review["expires"]),
            "vendor_window")
    fields(snapshot["rows"], TRACKED)
    for advisory, row in snapshot["rows"].items():
        fields(row, ("source", "version", "status", "page_sha256"))
        record = review["advisories"][advisory]
        require(row["source"] == record["successor"] and
                row["version"] == review["versions"][row["source"]] and
                row["status"] in ("vulnerable", "fixed") and hex_id(row["page_sha256"]),
                "vendor_record")
        require(record["review"] != "fixed" or row["status"] == "fixed", "vendor_disagreement")


def verify(review):
    snapshot, digest = load(PATH)
    require(review["vendor_sha256"] == digest, "vendor_digest")
    check_review(review, snapshot)


if __name__ == "__main__":
    folder, observed = sys.argv[1:]
    review = load(PATH.with_name("review.json"))[0]
    rows = {}
    for advisory in sorted(TRACKED):
        package = review["advisories"][advisory]["successor"]
        with (Path(folder) / (advisory + ".html")).open("rb") as stream:
            rows[advisory] = extract(stream.read(512 * 1024 + 1), advisory, package,
                                     review["versions"][package])
    result = dict(suite="trixie", observed=observed, rows=rows)
    check_review(review, result)
    print(json.dumps(result, indent=2, sort_keys=True))
