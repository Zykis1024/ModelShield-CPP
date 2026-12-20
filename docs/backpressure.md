# Bounded inference admission

`modelshield-server --queue-limit N` accepts 0 (default), 1 or 2 waiting
handlers per process. One generator runs at a time. Four HTTP workers leave
capacity for probes under steady inference load. Slow inbound connections
can still occupy HTTP workers. The transport backlog has a separate bound.
FIFO starts after authentication and parsing, not TCP connection order.

The absolute steady-clock deadline starts at handler entry and covers
authorization, parsing, waiting and generation. The queue wakes on release
or at most every 10 ms to check disconnect, quarantine and shutdown. A waiter
owns no KV state. An RAII lease removes abandoned tickets and releases the
active slot on exceptions. A full queue returns 503 model_busy with Retry-After
1. Wait expiry returns 504 generation_timeout. Neither enters the generator.
With queuing enabled, readyz adds queued and generation logs add queue_us.
The latter includes synchronization and excludes HTTP body receipt.

A signed data-plane grant is spent before queuing. Dispatch rechecks the
workload revision, TLS identity and grant freshness with the clock floor.
Rotation during a wait invalidates the grant. Clients must not replay it.
The gateway still skips busy replicas and preserves exclusive distributed
reservations. It maps these errors without retry or cloud fallback. No changes
to gateway or container defaults are required.

Run `ctest --preset inference -R 'http.queue|http.control|http.managed'`
after preparing real weights. The fixture exercises queue ordering, client
loss, health, timeout and saturation. A managed v2 server compares three
simultaneous generations against the serial answers. These are correctness
checks. This policy trades latency for fewer refusals on short bursts and
does not add parallel decode capacity.
