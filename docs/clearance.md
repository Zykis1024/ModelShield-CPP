# Dependency clearance before signing

The read-only clearance job consumes the assembled delivery and the
source comparison from the same workflow attempt. Artifact IDs and both
SHA-256 values come from upstream job outputs. Review on a fresh runner
reconstructs the entire release index using the current clock, including
the SBOM, scan, exception deadlines, OpenVEX, build and runtime evidence.
The comparison must cover both audited files for each architecture.
It must agree on request counts, policies, revisions and run identity.

```sh
python3 -I tools/clearance.py delivery "$INDEX_SHA" review/comparison.json \
  "$COMPARISON_SHA" "$REVISION" "$REF" "$RUN:$ATTEMPT" --require-eligible
```

Use Python 3.11+ on Linux with jsonschema, OpenSSL and GNU binutils.
Use independent pins. A locally changed receipt with a recomputed hash
has no authority. The receipt reports the tool digest as observed by
the trusted comparison job. The replay checks its format and the receipt
pin. It does not rebuild the compiler or scanner a second time.

A valid blocked report is a successful diagnostic run and withholds
provenance. A strict release request also fails the job. An inconsistent
report always fails. Eligibility alone grants no signing or release right.
The repository, event, branch and offline provenance checks still apply.
The development branch has no signing permission in this workflow.

In the [first joint replay](https://github.com/Zykis1024/ModelShield-CPP/actions/runs/50707642743)
both architectures reported 20 matches, four blockers, eight prior fixes
and four pending advisories. The reports recorded no runtime or lock
drift. The [review](../contracts/vex/review.json) keeps two gcc-14 and
two glibc cases open. Inspect the new report after a verified dependency
update. A disappearing match alone is insufficient evidence of a fix.
