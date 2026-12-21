# Bounded parallel inference

The loopback server accepts `--contexts 2 --queue-limit 1 --threads 2`
with an explicit payload SHA-256. The default remains a single owner.
The experimental mode stages two independently verified engine handles
and compares the manifest digest. Each engine still creates a fresh KV
context per request. Keep room for two complete weight sets and both
context allocations. No shared mutable inference object or cross-request KV
reuse is required. Slots are not a throughput guarantee.

Both loads must succeed before the service publishes ready. A failed second
load discards the pair. The trust store can still record a successfully
admitted generation. Recovery-file promotion, isolation builds, frozen
deployments, internal listeners and single-load telemetry are excluded.
Per engine the limits are 1 GiB of plaintext, 4096 context tokens and
16 CPU threads. These input budgets do not bound process RSS.

A lease selects a free slot in rotating order. If a waiter exists, new
arrivals cannot jump ahead. Timeout and disconnect remove that waiter.
Active plus waiting capacity is capped at three to leave a fourth HTTP
worker available for routine probes. Busy means all slots are occupied.
Only parallel mode includes active count and slot IDs in the readiness
snapshot and local generation events respectively.

With the real inference preset, run
`ctest --preset inference -R '^http[.](dual|parallel|managed|queue)$'`.
The fixture holds two slots, times out a waiter, verifies overflow, frees
one slot by disconnect and checks that only that slot is reused. A second
fixture refuses partial startup. The Qwen check verifies both reference
answers across four overlapping batches and checks all serials and slots.
