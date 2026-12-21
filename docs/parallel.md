# Bounded parallel inference

The loopback server accepts `--contexts 2 --queue-limit 1 --threads 2`
with an explicit payload SHA-256. The default remains a single owner.
The default two-slot mode stages two independently verified engine handles
and compares the manifest digest. Each engine still creates a fresh KV
context per request. Keep room for two complete weight sets and both
context allocations. No shared mutable inference object or cross-request KV
reuse is required. Slots are not a throughput guarantee.

Opt in with `--weights shared` on the pinned CPU backend. Both slots
then hold the same const model via shared ownership. Only one verified
load is required and readiness reports shared_weights and loads=1.
Each call owns its llama context, sampler and cancellation state. This
is logical read-only sharing, not OS-enforced write protection. Recheck
backend thread safety before changing the pinned backend or enabling GPU.

In independent mode both loads must succeed before the service publishes ready. A failed second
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
answers across four overlapping batches and checks all serials and slots in both modes, comparing answers across modes.

## Closed-loop comparison

Run `python3 -I benchmarks/scheduling.py --waves 128` after preparing
the model and building the inference preset. All three runs use the
same signed package, four inference threads in total, a fresh process
per configuration and two unmeasured reference answers. Three clients
arrive together, then wait for the entire batch to drain. One slot has
two waiting places, two slots have one. Every event must match a unique
serial and request ID, the expected answer and the expected load count.
Samples include neither prompts nor completion text.

Latency is client wall time. Throughput includes barrier, readiness
and sampling costs. Queue time is measured by the service. RSS in KiB
comes from ps after draining every eighth wave and the last wave. It
cannot bound transient peak memory. Compare local observations only.
Fixed order, scheduler load and warm caches can affect differences.
CI uses four waves and asserts correctness without timing thresholds.

The [128-wave Darwin arm64 run](../experiments/queue/scheduling.json)
observed 6.424, 6.142 and 6.147 requests/s respectively. Two-slot
sample maxima fell from 1,073,600 to 564,032 KiB with sharing. Other
local build activity overlapped this run. Keep the single-slot default.
