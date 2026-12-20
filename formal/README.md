# Bounded recovery safety model

The [model](Recovery.tla) abstracts the issuer CAS, the recovery witness
and the second quorum check in RecoveryVault.restore. Two nodes can prepare,
commit, drop or observe independently. A new epoch invalidates previous
authority. A committed head can outpace the archive by one generation.
Restoration can be interrupted by another commit or an election.

Download [TLC 1.8.0](https://github.com/tlaplus/tlaplus/releases/tag/v1.8.0)
and run `python3 -I formal/check.py /path/to/tla2tools.jar` with Java 21.
The script checks the release digest before starting TLC and uses a fresh
directory per run. The CI contract job runs both configurations.

With three epochs and three sequence numbers TLC generated 69,003 states
and found 14,413 distinct states. Type, ordering and freshness invariants
held. Disabling the second check produced a freshness counterexample at
state seven. The wrapper rejects a missing counterexample. Terminal states
at the finite bounds are allowed. No progress or fairness property is tested.

Digest uniqueness, atomic quorum transactions and honest storage are
assumptions. Model steps abstract real I/O and scheduling. This checks a
finite design model and leaves implementation conformance to the crash,
corruption and process tests.
