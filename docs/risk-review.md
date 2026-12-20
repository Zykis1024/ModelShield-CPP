# Comparing evaluated candidates

Run `python3 -I tools/risk_review.py NEW NEW_INDEX_SHA256 --previous OLD OLD_INDEX_SHA256`
on two previously verified, extracted evaluation directories. Omit the final
three arguments for a single snapshot. Use independent SHA-256 pins for the
release indexes. For a draft build, check the downloaded artifact against the
digest in the Actions API before taking its index pin. That check identifies a
CI output and gives no publisher attestation. In assembly, the immediate
read-back checks internal consistency only.

For each architecture the reader joins the decision, SBOM, scan, remediation
summary and OpenVEX statements by their pinned digests. It checks product
identity, subcomponent membership, scan time ordering and whether blocking
observations have corresponding reviews. A pending entry with a null match
remains pending. The output separates changed matches (including package
version and scanner fix state), newly pending, still pending, reviewed fixed
at scan time and absent without a fix. Policy and scanner database changes
are explicit. A database update alone cannot establish a code fix.

Only use this view for triage. It reads selected JSON reports and preserves
historical assessments. It does not execute a scanner, validate archive bytes,
refresh expiring decisions, grant exceptions or replace `tools/verify_supply.py`.
A zero exit means the comparison succeeded, even for blocked candidates.
Malformed or inconsistent inputs have no partial output.

In run 50651480699 attempt 1, both targets recorded 20 matches, 8 historical
fixes and 4 pending High matches on gcc-14 and glibc. All four scanner fix
states were `wont-fix`. Keep the hold until new evidence passes the full
policy. The observations apply only to that run and database.

Run the negative controls with `python3 -I tests/risk_review.py`.
