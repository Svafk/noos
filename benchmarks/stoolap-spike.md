# Stoolap spike

The candidate PAS schema and its queries had been checked against the Stoolap
documentation but never executed. This spike executes them against a real
Stoolap database and records, for each probe, whether it worked and what the
engine answered.

The data set is a handful of rows. Nothing here measures speed or size at
agent scale.

## Environment

| Item | Value |
| --- | --- |
| Date | 2026-12-04 |
| Stoolap | 0.5.1 from crates.io, `default-features = false`, feature `parallel` |
| Rust | rustc 1.98.1 (48a229cea 2026-09-01), `dev` profile |
| Machine | Apple M4, 24 GB RAM, macOS 27.2.1 (aarch64-apple-darwin) |

## Reproduce

```sh
cargo run -p pas-stoolap-spike -- run /tmp/pas-stoolap-spike
```

The directory must be an absolute path; it is deleted and recreated. The
program prints the table in the Results section. Volume identifiers,
timestamps and transaction ids in the Observed column differ from run to run.

The cross-architecture check:

```sh
rustup target add x86_64-apple-darwin
cargo build -p pas-stoolap-spike
cargo build -p pas-stoolap-spike --target x86_64-apple-darwin
arch -x86_64 target/x86_64-apple-darwin/debug/pas-stoolap-spike write /tmp/pas-x86
target/debug/pas-stoolap-spike verify /tmp/pas-x86
```

## Findings

1. **The schema works with one change.** Twelve of the thirteen statements
   are accepted as written. The explicit B-tree index on `messages(episode_id)`
   is refused, because a foreign-key column already carries an index and a
   column takes one index (S13). The statement is dropped from the schema.
2. **Queries A to H all run** and return the expected rows.
3. **The four constructs the documentation left unconfirmed all work:**
   table-level `CHECK`, including together with `DEFAULT` (U1a to U1c); an
   HNSW index on a nullable `VECTOR` column (U2a, U2b); `UPDATE ... RETURNING`
   (H); and a bound parameter in `AS OF TRANSACTION` and `AS OF TIMESTAMP`
   (U4a, U4b).
4. **Query A needs one more predicate.** A row whose embedding is `NULL` is
   returned with a `NULL` distance, sorted last (A). A recall query should add
   `embedding IS NOT NULL`.
5. **`AS OF` history does not survive a checkpoint or a reopen.** The same
   query that works in the session (E, U4a, U4b) is refused after
   `PRAGMA checkpoint` in that session (P2, P3) and after the database is
   closed and opened again (P4, P5). A restart alone is enough: with
   `checkpoint_on_close=off` and no checkpoint requested, the committed rows
   are back after the reopen (R2) and the same `AS OF` queries are refused
   (R3, R4). History kept as explicit rows (query B) is unaffected (P6). A
   PAS adapter therefore cannot use `AS OF` for anything that has to hold
   across a restart or a migration.
6. **A closed database directory can be copied and opened.** The copy passes
   `PRAGMA verify` and holds the same logical content as the source (X1 to
   X6). The copy included `db.lock`; the copy opened with it present.
7. **The engine's lock guards a directory, not an agent.** A second process
   is refused while the first holds the database open (L1). A copy of the
   directory taken while the database is open, with nothing checkpointed,
   opens in a second process while the source is still open, passes
   `PRAGMA verify` and holds the same logical content (L2 to L4). The copy
   was taken while no write was in progress; a copy taken during a write was
   not tried. Two live copies of one agent's state are therefore one
   directory copy away, and single ownership has to be enforced by the PAS
   lease and by whoever checks the epoch, not by the storage engine.
8. **x86-64 and ARM64 read each other's files, with a caveat.** A database
   written by an x86-64 build was opened by the ARM64 build, and the reverse:
   `PRAGMA verify` reported every volume `ok`, and the digest of the logical
   content was `dfc05cfbd98ebd12` on both sides in both directions. The x86-64
   build ran under Rosetta 2 on the same machine and operating system. No copy
   between two physical machines, between operating systems, or to a
   big-endian target was made.

Not covered: concurrent writers, a process killed in the middle of a write,
a copy taken during a write, an upgrade between Stoolap
versions, and any measurement of size or time. Whether the HNSW graph is
stored or recomputed at open was not examined; X6 shows only that the vector
query answers correctly on the copy.

## Results

"Worked" means the probe behaved as the probe's description says. For U1a and
U1b that means the engine refused the statement.

| ID | Probe | Result | Observed |
| --- | --- | --- | --- |
| V0 | engine version (`SELECT VERSION()`) | worked | stoolap 0.5.1 (commit: unknown, built: 2026-12-04T18:37:49Z) |
| S1 | create `agent_identity` | worked | created |
| S2 | create `journal_steps` | worked | created |
| S3 | create `episodes` | worked | created |
| S4 | create `messages` | worked | created |
| S5 | create `memory_items` | worked | created |
| S6 | create `idx_mem_key` (BTREE) | worked | created |
| S7 | create `idx_mem_emb` (HNSW, nullable column) | worked | created |
| S8 | create `pending_effects` | worked | created |
| S9 | create `idx_effects_state` (BITMAP) | worked | created |
| S10 | create `capability_grants` | worked | created |
| S11 | create `agent_lease` | worked | created |
| S12 | create `migrations` | worked | created |
| S13 | create `idx_messages_episode` (BTREE) on a foreign-key column | did not work | an index already exists on column 'episode_id' |
| S14 | insert the seed rows | worked | inserted |
| U1a | table-level `CHECK (id = 1)` rejects a second lease row | worked | rejected: CHECK constraint failed for table agent_lease: (id = 1) |
| U1b | table-level `CHECK (status IN (...))` rejects an unknown status | worked | rejected: CHECK constraint failed for table journal_steps: status IN ('started', 'committed', 'failed', 'compensated') |
| U1c | `DEFAULT 'started'` together with `CHECK` | worked | 1 row(s): started |
| U2a | HNSW index on a nullable `VECTOR` column accepts a NULL embedding | worked | 1 row(s): k3 |
| U2b | `EXPLAIN` of query A (is the HNSW index used?) | worked | Limit 20 / TopN dist ASC / Project memory_key, version_id, content, dist / NearestHnsw memory_items embedding Cosine (retired_step IS NULL) / else SeqScan memory_items (retired_step IS NULL) |
| D | record `CURRENT_TRANSACTION_ID()` with a step inside a transaction | worked | stored id 24 equals the transaction's id |
| A | semantic recall over current beliefs (`VEC_DISTANCE_COSINE`, `ORDER BY`, `LIMIT`) | worked | 3 row(s), nearest first: k1=0, k2=0.9939620012563896, k3=NULL |
| B | durable belief state before step 1042 (explicit history columns) | worked | 2 row(s): k1,k4 |
| C | retire memory derived from a poisoned source (JSON `->>` in `WHERE`) | worked | 2 rows retired (k2, k3) |
| E | `AS OF TRANSACTION <literal>`: beliefs as they were before C | worked | 3 row(s): k1,k2,k3 |
| F | `LEFT JOIN ... AS OF TIMESTAMP`: rows added since a point in time | worked | 1 row(s): k5 |
| G | reconciliation worklist (`state IN ('pending','dispatched')`) | worked | 2 row(s): effect-a,effect-b |
| H / U3 | `UPDATE ... RETURNING`: take the lease and read the new epoch | worked | 1 row(s): 8 |
| U4a | `AS OF TRANSACTION $1` with a bound parameter | worked | 3 row(s): k1,k2,k3 |
| U4b | `AS OF TIMESTAMP $1` with a bound parameter | worked | 3 row(s): k1,k2,k3 |
| P1 | `PRAGMA checkpoint` | worked | Checkpoint completed successfully |
| P2 | query E after `PRAGMA checkpoint`, same session | did not work | invalid argument: AS OF point is older than table 'memory_items' still holds: its oldest point is 2026-12-04 18:39:40.929243 UTC |
| P3 | `AS OF TIMESTAMP` after `PRAGMA checkpoint`, same session | did not work | invalid argument: AS OF point is older than table 'memory_items' still holds: its oldest point is 2026-12-04 18:39:40.929243 UTC |
| P4 | query E after close and reopen | did not work | invalid argument: AS OF TRANSACTION 24: the transaction has no committed write in the history the database keeps |
| P5 | `AS OF TIMESTAMP` after close and reopen | did not work | invalid argument: AS OF point is before the oldest point the database keeps: the oldest point it can read is 2026-12-04 18:39:41.173022 UTC |
| P6 | query B (explicit history) after close and reopen | worked | 2 row(s): k1,k4 |
| X1 | `PRAGMA verify` on the source | worked | all 9 tables `ok` |
| X2 | copy the closed database directory | worked | 29 file(s), 41155 bytes |
| X3 | open the copy | worked | opened |
| X4 | `PRAGMA verify` on the copy | worked | all 9 tables `ok` |
| X5 | logical content of the copy equals the source | worked | identical, digest a0fd4871ad3efc8b |
| X6 | query A on the copy | worked | 2 row(s): k1,k5 |
| R1 | `AS OF TRANSACTION` in the session, `checkpoint_on_close=off`, no checkpoint | worked | 3 row(s): k1,k2,k3 |
| R2 | committed rows are present after close and reopen without a checkpoint | worked | 1 row(s): k1 |
| R3 | `AS OF TRANSACTION` after close and reopen without a checkpoint | did not work | invalid argument: AS OF TRANSACTION 21: the transaction has no committed write in the history the database keeps |
| R4 | `AS OF TIMESTAMP` after close and reopen without a checkpoint | did not work | invalid argument: AS OF point is before the oldest point the database keeps: the oldest point it can read is 2026-12-04 18:48:13.815630 UTC |
| L1 | a second process is refused while the first holds the database open | worked | refused: error: database is locked by another process |
| L2 | copy the directory while the database is open, nothing checkpointed | worked | 2 file(s), 11944 bytes |
| L3 | a second process opens the copy while the source is still open | worked | opened; arch aarch64 digest dfc05cfbd98ebd12; PRAGMA verify: 9 table(s) ok |
| L4 | logical content of the live copy equals the source | worked | identical, digest dfc05cfbd98ebd12 |

The digest is 64-bit FNV-1a over a text dump of every table in key order. It
compares two dumps and is not a cryptographic hash.
