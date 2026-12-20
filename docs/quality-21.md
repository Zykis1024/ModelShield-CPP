# Trust and resource ownership review

The audit starts from `a3851d2`. Both native jobs must fetch the same reviewed
gateway revision as the joint and supply contracts. The published BinaryGuard
v1 tool remains pinned by its original digest. Standalone scanner development
does not silently replace that tool. No new signing branch is authorized.

| Invariant | Failure case | Regression check |
| --- | --- | --- |
| Descriptor ownership moves once | fdopen refuses incompatible mode | core.transfer keeps the original descriptor valid |
| Exact trust state transfer | EINTR, short read or write, EOF, EIO | core.transfer retries only interrupted calls and positive progress |
| No uncommitted identity repair | inconsistent log, lost election or changed head | issuer_recovery checks the unchanged witness and damaged copy |
| Same release history | crash after commit and partial selector switch | consensus drill with the pinned gateway on both architectures |

Recovery now validates the log revision and value, current head revision and
value, release epoch, owner and election term together in etcd **before**
advancing the local witness or repairing either ciphertext. The local lock
still serializes file effects. The single-host trust assumptions in
[issuer recovery](issuer-recovery.md) still apply.

Local baseline on macOS ARM64 was 62 tests for each of debug, release and
sanitize, plus 8 journal tests. Reproduce with the CMake presets and
`python3 -I tests/issuer_recovery.py`. Native Linux integration additionally
covers the actual model, mTLS traffic and issuer failover. The C++ core remains
independent of the Python host controller. Shared quota integration and
long-running load tests are separate work.
