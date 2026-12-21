# Debian disposition check

On 2026-12-21 the Debian tracker marked the reviewed trixie versions
as vulnerable for all four remaining records. The [extracted rows](../contracts/vex/debian.json)
retain each page digest. The versioned review input pins those rows by
digest in the release index chain. No exception or clearance is granted.
A source-package disposition alone does not establish application impact.

| Source package | Version | Debian tracker |
|---|---|---|
| gcc-14 | 14.2.0-19 | [102010](https://security-tracker.debian.org/tracker/CVE-2026-102010), [95619](https://security-tracker.debian.org/tracker/CVE-2026-95619) |
| glibc | 2.41-12+deb13u6 | [146837](https://security-tracker.debian.org/tracker/CVE-2026-146837), [146838](https://security-tracker.debian.org/tracker/CVE-2026-146838) |

For a new review, save each HTTPS page under its CVE identifier plus
`.html` in an independent directory. Use the intended source versions
from the signed Debian indexes on both architectures. Run
`python3 -I tools/vendor.py DIRECTORY YYYY-MM-DD` against the proposed
review, check the result manually and refresh the digest. Exact match
on source, release and version is required. A missing or ambiguous
entry stops extraction. A changed page digest requires independent review.
The evidence is a manual snapshot. The tracker pages are not signed.

A positive vendor row only permits further review. Both native builds,
new SBOMs, scans, VEX, freshness and independent clearance still have to
pass. Do not substitute a fix from another Debian suite or shorten the
release checks.
