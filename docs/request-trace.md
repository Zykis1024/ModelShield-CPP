# Offline request tracing across three repositories

The native verification job derives a request index only after the existing
joint gate checks the signature and recomputes the decision. Reproduce from
the downloaded live evidence directory using the decision SHA-256 from
the trusted verify job log.

```sh
python3 -I tools/request_trace.py "$EVIDENCE" "$VERIFIED_DECISION_SHA" > build/request-trace.json
```

The indexer requires a trusted digest. Computing that pin from untrusted
input would defeat the trust boundary. It checks both BinaryGuard receipts,
the referenced reports, runtime and weight identities, gateway deployment
and paired observations. The release manifest describes binaries. The model
package manifest binds the model used by the joint run. They have different
digests. The phase 31 gateway is pinned for new runs. The published
BinaryGuard 0.5.0 audit remains the v1 compatibility boundary.

Each lookup key is SHA-256 over UTF-8 `ms-trace-v1:<decision digest>:<request ID>`.
Operators can join an existing ID without exporting raw IDs, prompts, output
digests or model text. IDs are pseudonymous. Anyone with a candidate ID and
the decision digest can test for membership. Only the index digest goes into
the workflow summary. The index covers the paired HTTP exercise including
controls, not unrelated requests or all failover traffic.

Replayed [the previous double build](https://github.com/Zykis1024/ModelShield-CPP/actions/runs/50651480699)
using independently recorded decision pins. Each architecture had 35 gateway
and 32 direct completions, three gateway refusals, two engine refusals, two
mock controls, one context rejection and one cancellation. Exchanging the
architecture pins failed. This replay uses the earlier gateway revision.
