# Benchmarks

Reproducible measurements. Every result recorded here states the command that
produced it, the hardware, and the versions of the toolchain and engines used.

| Result | Program | Content |
| --- | --- | --- |
| [`stoolap-spike.md`](stoolap-spike.md) | `stoolap-spike/` | Whether the candidate PAS schema and queries run on Stoolap. No timing or size numbers. |
| [`storage-scale.md`](storage-scale.md) | `storage-scale/` | A memory table of 100,000 rows with vectors on Stoolap and SQLite: load, checkpoint, disk size, reopen, nearest-neighbour query, peak memory. |
| [`storage-torn-copy.md`](storage-torn-copy.md) | `storage-torn-copy/` | A journal store copied while it is written, with its write-ahead log cut: what the copy holds when it is opened and verified. |
