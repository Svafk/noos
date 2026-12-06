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

`during-submission` runs in two cases (the ERP committed, and the call never
reached it), so it has ten runs; the other points have five.

## Results

Apple M4, macOS, rustc 1.98.1, Stoolap with `sync_mode=full`, at commit
`cdaa4a3` plus this change.

| Point | Package (bytes) | Fence to first action, median (ms) | Range (ms) | Runs |
| --- | --- | --- | --- | --- |
| before-approval | 7,609 | 177.2 | 158.4 – 263.6 | 5 |
| awaiting-approval | 8,058 | 159.4 | 155.6 – 268.8 | 5 |
| during-submission | 8,823 | 259.4 | 153.4 – 276.0 | 10 |

The times fall into two groups, near 160 ms and near 260 ms, at every
point; what puts a run in one group or the other was not measured. The
package grows with the journal: each point carries the entries of the
previous one and more.
