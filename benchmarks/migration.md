# Migration: package size and time from fence to first action

What one migration of the procurement agent costs between two `pas-node`
processes of the reference runtime (`adapters/reference`), at each of the
three migration points of `examples/enterprise-procurement`.

The numbers come from the conformance cases in
`conformance/migration/tests/migration.rs`, which print them; there is no
separate program.

## What is measured

- **Package size**: the bytes of the package file the source writes
  (PAS-0002, encrypted for the destination).
- **Fence to first action**: wall-clock time in the test process from the
  authority's answer to the source's `BeginHandover` (the source's journal
  already ends with the lease transfer) to the destination's first call to
  the ERP or the approver. It includes the rest of the source process
  (sealing, writing the package file with `fsync` and rename, exiting), the
  start of the destination process, steps 7 to 13 of PAS-0003 (storing,
  verifying and importing the package into Stoolap, `Activate`, the
  acceptance record and its renewal, reconciling) and the renewal before the
  first call. Testbed calls are in-process and their own cost is small, but
  every call is one frame each way over a pipe.

## Command

```sh
for i in 1 2 3 4 5; do
  cargo test -q --release -p pas-conformance-migration -- --nocapture --test-threads=1 migrates
done
```

`during-submission` runs in two cases: the ERP committed the submission and
its answer was lost (`LoseReply`, N-DUP-01), and the call never reached the
ERP (`NeverArrives`). Each line the tests print names its case.

## Results

Apple M4, macOS, rustc 1.98.1, Stoolap with `sync_mode=full`.

The node writes its state to a snapshot file, with `fsync` and rename,
before each call after its journal has grown (`pas-node restart` reads
it). The first table is with the snapshot, at this change on `2f5aeea`. The
second is `2f5aeea` itself, without the snapshot, run in the same session
with the same command.

| Point | Package (bytes) | Fence to first action, median (ms) | Range (ms) | Runs |
| --- | --- | --- | --- | --- |
| before-approval | 7,609 | 216.8 | 209.5 – 237.2 | 5 |
| awaiting-approval | 8,058 | 195.8 | 189.4 – 268.9 | 5 |
| during-submission, `LoseReply` | 8,823 | 199.9 | 192.6 – 360.4 | 5 |
| during-submission, `NeverArrives` | 8,823 | 190.3 | 179.4 – 241.2 | 5 |

Without the snapshot (`2f5aeea`):

| Point | Package (bytes) | Fence to first action, median (ms) | Range (ms) | Runs |
| --- | --- | --- | --- | --- |
| before-approval | 7,609 | 161.7 | 150.8 – 314.1 | 5 |
| awaiting-approval | 8,058 | 202.5 | 147.2 – 225.5 | 5 |
| during-submission, `LoseReply` | 8,823 | 251.2 | 147.1 – 273.4 | 5 |
| during-submission, `NeverArrives` | 8,823 | 174.8 | 148.0 – 348.1 | 5 |

The ranges of the two overlap at every point, and five runs do not show
whether the snapshot costs anything here. An earlier run at `cdaa4a3`
found the times in two groups, near 160 ms and near 260 ms; what puts a run
in one group or the other was not measured. The package grows with the
journal: each point carries the entries of the previous one and more.
