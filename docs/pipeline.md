# Bounded read-ahead

Set LoadPolicy.pipeline_reads or pass --pipeline-reads to modelshield-infer
with the sealed loader. The default stays serial. A dedicated producer
reads and hashes the same ordered ciphertext bytes from the pinned handle.
Two slots each carry up to eight wire records, totalling 1,048,848 bytes.
The caller alone authenticates, decrypts, writes and clears each plaintext
record. A rejected record wakes the producer and joins it before returning.
A producer failure wakes the consumer. EOF, digest, final tag, trust and
scratch checks remain mandatory before the engine sees a handle.

Run `python3 -I benchmarks/pipeline.py` after preparing the locked inputs
and release inference preset. Three ABBA blocks use the same ephemeral
package. Each load performs two generations and compares the response
digest. [Local measurements](../experiments/scale/pipeline.json) on
macOS ARM64 with Qwen2.5 0.5B show the following medians in milliseconds.

| Reader | Verify and decrypt | Total load |
|---|---:|---:|
| Serial | 929.91 | 1137.17 |
| Read-ahead | 765.93 | 971.42 |

The extra worker and bounded memory cost are opt-in. This run establishes
neither a portable latency threshold nor a result for 7B or slow storage.
