# Storage

Storage adapters: implementations of the `Store` trait of `pas-journal`
(`core/journal/src/store.rs`).

A storage engine is a replaceable implementation detail. The normative format
is the logical state and the journal, not any engine's on-disk layout. An
adapter holds the signed bytes of each entry by sequence number and returns
them unchanged; the journal verifies whatever it reads, so an adapter is not
trusted.

| Crate | Content |
| --- | --- |
| `stoolap/` (`pas-storage-stoolap`) | The journal on Stoolap 0.5.1, opened with `sync_mode=full`. Byte strings are stored as lowercase hexadecimal `TEXT`, because Stoolap has no binary type. |
| `testkit/` (`pas-storage-testkit`) | Shared tests: the storage contract, journals to write, the export digest. |

The Stoolap adapter keeps one journal per database directory and one row per
entry: the sequence number, the signed bytes, and the index fields (`kind`,
`epoch`, `idempotency_key`, `digest`) derived from the entry. An append
checks, inside one transaction, that the sequence number equals the number of
entries held, so no entry is overwritten and no gap is left. It does not use
the engine's history (`AS OF`), which does not survive a restart (see
[`benchmarks/stoolap-spike.md`](../benchmarks/stoolap-spike.md)).

The second implementation of the trait is `MemoryStore` in `pas-journal`;
the tests compare the adapter with it.

## What is tested

- **The storage contract** (`pas_storage_testkit::check_contract`): an empty
  store holds nothing; an append at a gap or over an existing entry fails and
  stores nothing; bytes are read back unchanged; nothing is read past the
  end; the journal verifies.
- **Close and reopen**: the published journal vectors
  (`specification/vectors/journal/valid.txt`) verify against their known
  position after the store is closed and opened again.
- **The same journal, the same export** (`stoolap/tests/store.rs`): a journal
  of 600 entries written through `Journal::append` into Stoolap and into a
  store in memory has the same SHA-256 export digest in both, before and
  after Stoolap is reopened; the published vectors give the same digest in
  Stoolap and in `MemoryStore`. The export digest is the SHA-256 over, for
  each entry in sequence order, its length as four big-endian bytes followed
  by its signed bytes.
- **A copy taken while the store is written**: see
  [`benchmarks/storage-torn-copy.md`](../benchmarks/storage-torn-copy.md).

```sh
cargo test -p pas-storage-stoolap
```

## Limits

- One process at a time: Stoolap refuses a second process on the same
  directory. The journal's single-writer rule is enforced by the lease, not
  by storage; a copied directory opens as a second store.
- No measurement of append throughput, or of a journal larger than a few
  hundred entries, has been made on the adapter.
