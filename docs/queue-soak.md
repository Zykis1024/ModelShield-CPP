# Managed queue endurance check

After preparing the inference build and locked weights, run
`python3 -I benchmarks/queue_soak.py --waves 384`. The default is 128 waves.
The CI real-model lane uses four. Each run creates a temporary trust store,
signs and seals the local Qwen weights at generation 7, starts one CPU process
with two FIFO waiting slots, then moves the package and data key offline.

Two reference responses must differ. Each wave starts three callers together
and alternates which reference each should match. Arrival order may vary.
The reader joins the generation events by request ID, requires contiguous
serial numbers, checks an empty KV position at every successful start and
checks readiness, queue depth, scratch contents and load count after draining.
Every eighth wave begins with a context overflow and a 10 ms deadline. Both
must reach the engine, produce the expected error and leave the next wave healthy.
The committed generation must still be 7 after shutdown.

The reported p95 uses nearest rank over successful concurrent HTTP calls.
Elapsed time starts before the reference requests and ends after drain.
Descriptor and RSS trends compare medians of the first and last quarters
of **last-generation events**, sampled before sending the final reply.
Transient earlier sockets may still be closing. The descriptor tolerance is
one. RSS and latency are descriptive, with no portable timing or leak claim.
Only aggregates leave the process. The [local observation](../experiments/queue/managed.json)
covers the recorded duration on one machine. Longer runs can use up to
10,000 waves. Run `python3 -I tests/queue_soak.py` for offline telemetry mutations.

## Paced endurance

Run `python3 -I benchmarks/queue_soak.py --profile 1h` after preparing
the inference preset and pinned weights. Other durations are 10m, 6h,
12h and 24h. Choose either a duration or a wave count. The duration
profile anchors three concurrent requests to each five-second slot,
including a final slot at the requested duration. Two negative requests
precede every eighth wave starting with wave zero. A missed slot,
missing serial, cross-request answer, incomplete drain, or incorrect
fault fails the run. Stderr shows aggregate progress once per minute.
Only a successful shutdown produces the JSON report.

Profile checks allow at most one additional median descriptor and
16 MiB of median RSS growth between the first and last quarter.
These are laboratory budgets for a paced workload with an idle period
between bursts. Use the wave-count run to measure back-to-back pressure.
CI replays the [hour observation](../experiments/queue/hour.json),
including schedule, counters, resource trends and pinned input identities.
It does not rerun a one-hour model session on every change.

On the ARM64 macOS host, 721 waves took 3,600.504 seconds. There were
2,165 successful generations including two references and 182 intentional
rejections, divided equally between invalid input and timeout. The server
loaded once. Successful wave requests had a p95 of 443.16 ms. The first
and last quarter medians were six descriptors each and 438,624 versus
419,600 KiB RSS. These observations cover a single one-hour run with the
default single context. Longer profiles are available but unmeasured.
