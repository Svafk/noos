# Storage scale

One memory table with 100,000 rows and a vector per row, loaded into Stoolap,
checkpointed, closed and opened again. The measurement asks what the storage
engine costs at the size of a long-lived agent's memory: time to load, to
checkpoint and to open, space on disk, and memory in use.

It measures the engine, not PAS. No journal, package or adapter exists in
these numbers; the "disk" column is the engine's own directory, which is not
a PAS package.

## Environment

| Item | Value |
| --- | --- |
| Date | 2026-12-05 |
| Stoolap | 0.5.1 from crates.io, `default-features = false`, feature `parallel` |
| Rust | rustc 1.98.1 (48a229cea 2026-09-01), `release` profile |
| Machine | Apple M4, 24 GB RAM, internal SSD, macOS 27.2.1 (aarch64-apple-darwin) |

## Reproduce

```sh
cargo build --release -p pas-storage-scale
target/release/pas-storage-scale all /tmp/pas-storage-scale
```

The directory must be an absolute path. A row count may follow it; the
default is 100000. The program prints the table in the Results section; a
run takes a few minutes, most of it building the HNSW index four times.

## Method

- **Data.** Each row has an integer key, a text key, about 100 bytes of text,
  a vector of 384 or 1024 `f32` values, a small JSON provenance value, an
  integer step and a timestamp. Values come from a fixed generator, so every
  run loads the same rows. The vectors are uniform random numbers, not real
  embeddings.
- **Cases.** `stoolap-plain` has no vector index. `stoolap-hnsw` creates an
  HNSW index (`m = 16`, `ef_construction = 200`, `ef_search = 64`, cosine)
  after the rows are loaded.
- **Load.** 1,000 rows per transaction, 100 transactions, one writer.
- **Durability.** Stoolap is asked to sync every commit to the disk with
  `sync_mode=full`. On macOS it syncs its write-ahead log with
  `File::sync_all`, which issues `F_FULLFSYNC`. This was read from the
  Stoolap 0.5.1 source. The system calls were not traced.
- **Checkpoint.** `PRAGMA checkpoint`.
- **Reopen.** A new process opens the database, counts the rows, and asks six
  times for the 20 nearest neighbours of row 1's vector among current rows.
  "First" is the first query, "warm" the median of the other five. Every case
  must return row 1 as the nearest neighbour, and does.
- **Memory.** Each load and each reopen runs in a process of its own under
  `/usr/bin/time -l`; the column is the peak resident set size of that
  process.

## Results

One run. Times in seconds, sizes in MB (10^6 bytes).

| Case | Dim | Rows | Load s | HNSW build s | Checkpoint s | Close s | Disk MB | Load peak RSS MB | Open s | Count s | First k-NN s | Warm k-NN s | Reopen peak RSS MB |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| stoolap-plain | 384 | 100000 | 0.940 | n/a | 0.240 | 0.078 | 159.8 | 457.8 | 0.008 | 0.001 | 0.063 | 0.053 | 662.5 |
| stoolap-hnsw | 384 | 100000 | 0.834 | 16.261 | 0.162 | 0.053 | 159.8 | 654.7 | 16.568 | 0.000 | 0.007 | 0.002 | 591.4 |
| stoolap-plain | 1024 | 100000 | 1.124 | n/a | 0.330 | 0.024 | 416.5 | 649.3 | 0.008 | 0.000 | 0.122 | 0.099 | 649.7 |
| stoolap-hnsw | 1024 | 100000 | 1.033 | 39.238 | 0.322 | 0.117 | 416.5 | 1099.8 | 40.148 | 0.000 | 0.016 | 0.005 | 1287.1 |

The vectors alone are 153.6 MB at 384 dimensions and 409.6 MB at 1024.

The run that produced these numbers also measured a second engine, which has
since been removed from the program; the Stoolap cases ran in processes of
their own and are reported as they were measured. The program as it is now
was not run again.

An earlier complete run on the same machine gave the same disk sizes and
HNSW build times within 1%, an open time of 51.4 s instead of 40.1 s for
`stoolap-hnsw` at 1024 dimensions, and reopen peak memory between 534 and
1130 MB. Open time and peak memory therefore vary between runs by more than
the other columns, and one run does not bound them.

## Findings

1. **Stoolap does not store the HNSW graph; it rebuilds it at every open.**
   The directory has the same size with and without the index (159.8 MB,
   416.5 MB), and opening the indexed database takes as long as building the
   index did: 16.6 s against 16.3 s at 384 dimensions, 40.1 s against 39.2 s
   at 1024. Without the index the same database opens in 0.008 s. For a
   migration this is the dominant cost of resuming on Stoolap with a vector
   index, and it is paid by the destination before the first query.
2. **Stoolap keeps the table in memory.** Reopening and querying took 590 to
   1290 MB of resident memory, for 160 to 420 MB of data on disk.
3. **Load and checkpoint.** About one second to load and 0.16 to 0.33 s to
   checkpoint, with every commit synced.
4. **Disk size.** The directory is 4% and 2% above the raw vector bytes.
5. **What the index buys.** A warm nearest-neighbour query took 2 to 5 ms
   with HNSW and 50 to 100 ms without an index. HNSW results are
   approximate; recall was not measured beyond the nearest neighbour being
   the expected row.

## Not measured

- Recall of the HNSW index, and any other index parameters.
- Real embeddings, which cluster and may build and search differently from
  uniform random vectors.
- Incremental inserts into an existing HNSW index, updates, deletes, and
  concurrent readers.
- Other machines, operating systems and file systems; `sync_mode=normal`.
- The size of a PAS package.
