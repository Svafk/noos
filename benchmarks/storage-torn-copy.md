# Torn copy of a journal store

A store directory copied while a writer is appending to it is what a careless
backup, a file sync, or a migration that copies the store produces. The
question is whether such a copy can be taken for a valid journal that is not
a prefix of the real one. The journal verifies every entry it reads, so a
copy must either fail to open, fail verification, or hold a valid prefix of
the source.

## Environment

| Item | Value |
| --- | --- |
| Date | 2026-12-05 |
| Adapter | `pas-storage-stoolap` (Stoolap 0.5.1, `sync_mode=full`) |
| Rust | rustc 1.98.1, `release` profile |
| Machine | Apple M4, 24 GB RAM, internal SSD, macOS 27.2.1 |

## Reproduce

```sh
cargo build --release -p pas-storage-torn-copy
target/release/pas-storage-torn-copy /tmp/pas-torn-copy 12
```

The directory must be an absolute path. The program prints one Markdown row
per examined copy and exits with status 1 if any copy holds a valid journal
that is not a prefix of the source. A run of 12 trials takes about 45
seconds.

## Method

- In each trial a writer thread appends 900 entries (intent, result,
  message, repeated) to a fresh store through `Journal::append`. Each append
  is one transaction with a synced commit.
- After a delay (150 ms, then 250 ms more in each trial) the main thread
  copies every file of the store directory with `std::fs::copy`, one after
  another, while the writer goes on.
- From that copy four variants are made: unchanged, and with the
  write-ahead log cut by its last byte, its last 100 bytes, and to half its
  length. A cut stands in for a copy that caught a write half done.
- Each variant is opened in a process of its own, the journal in it is
  verified from its genesis position, and its export digest is compared with
  the same number of entries of the source. What the engine writes to
  standard error while it opens the variant is recorded.

## Results

All 48 variants (12 trials × 4 cuts) held a **valid prefix** of the source
journal. None was refused at open, none failed verification, and none held
entries that the source does not have.

Entries held by each variant, per trial:

| Trial | Entries appended while copying | Bytes copied | Copy ms | Unchanged | Last 1 B cut | Last 100 B cut | Half cut |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | 36–38 | 25648 | 8.8 | 38 | 37 | 37 | 18 |
| 1 | 106–107 | 72623 | 0.7 | 108 | 107 | 107 | 53 |
| 2 | 173–175 | 117603 | 3.9 | 175 | 174 | 174 | 87 |
| 3 | 206–208 | 139764 | 9.0 | 208 | 207 | 207 | 103 |
| 4 | 291–292 | 196882 | 1.2 | 293 | 292 | 292 | 146 |
| 5 | 353–355 | 238595 | 9.7 | 355 | 354 | 354 | 177 |
| 6 | 434–436 | 293098 | 4.6 | 436 | 435 | 435 | 218 |
| 7 | 495–496 | 334172 | 1.5 | 497 | 496 | 496 | 248 |
| 8 | 536–537 | 361709 | 2.5 | 538 | 537 | 537 | 269 |
| 9 | 618–619 | 416193 | 4.0 | 619 | 618 | 618 | 309 |
| 10 | 701–702 | 472676 | 0.9 | 703 | 702 | 702 | 351 |
| 11 | 733–735 | 494180 | 4.6 | 735 | 734 | 734 | 367 |

"Entries appended while copying" is the writer's count just before and just
after the copy. A copy can hold one entry more than the second count,
because the count is updated after `append` returns.

What Stoolap reported while opening the variants:

- Nothing for the 12 unchanged copies.
- For each of the 36 cut variants, that the log "ended in N bytes no whole
  record holds; they were cut".
- For each of the 12 one-byte cuts, and for one half cut (trial 1), also
  "Recovery: 1 entries skipped (from aborted/uncommitted transactions)": the
  last transaction had lost its commit record and was dropped.

## Findings

1. **A torn copy is a shorter valid journal, not a corrupt one.** Stoolap
   recovers a cut write-ahead log to its last whole commit, and the journal
   verifies what remains. No variant was rejected.
2. **Therefore truncation is silent.** A store copied during a write opens
   cleanly with entries missing at the end, and the engine's messages go to
   standard error, not to the caller. Only a verifier that knows a position
   the journal has reached, from a lease handover or a checkpoint held
   outside the store, can tell (`specification/journal.md`, section 5.3). A
   package or a migration that carries a store, or a log tail, must carry
   that position signed, and the destination must verify against it. This is
   the storage side of catalogue cases N-RBK-01, N-FLT-06 and N-FLT-07.
3. **The unchanged copies were not torn.** A copy took 0.7 to 9.7 ms, and in
   none of the 12 trials did it end inside a write: Stoolap reported no
   partial record. The cut variants are what show behaviour on a torn tail;
   the plain copies alone would not have.

## Not covered

- A copy that catches a write in the middle of a Stoolap volume file during
  a checkpoint; only the write-ahead log was cut.
- Corruption other than truncation: flipped bits or reordered records in the
  engine files. The journal's signatures would reject altered entries, but
  what the engine does on open was not tested.
- A process killed during `append` (catalogue case N-FLT-09).
- Other file systems, operating systems, and copy tools.
