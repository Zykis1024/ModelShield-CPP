# Joint shared admission

The native job checks out the gateway revision in contracts/joint.json.
The consensus drill starts an ephemeral Redis instance on its own internal
network with only the two gateway clients. The gateways have a common
registered identity and v2 quota namespace. Redis initialization runs
once before serving. The harness verifies the digest-pinned image, exact
network membership, read-only filesystem and lack of published ports.
No cloud provider, real client credentials or persistent quota state are used.

Before identity rotation, the east gateway must complete a local model
request. The west gateway receives the same idempotency key and must
return a duplicate-request refusal. After rotation and workload renewal,
reverse the order with a fresh key. For each pair, correlate both request
IDs against all inference replicas and require exactly one successful
generation belonging to the first request. Consensus schema 6 requires
both observations. The gate rejects missing or altered results.

Redis here is a lab fixture. The gateway project tests durable balances,
outages and planned failover separately. The released BinaryGuard archive
and policy remain pinned. A separate build of the newer source repeats
the comparison on the same native candidates.
