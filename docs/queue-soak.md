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
