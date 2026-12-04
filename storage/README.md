# Storage

Storage adapters: implementations of the storage trait defined by the core,
one crate per engine (for example `storage/stoolap`, `storage/sqlite`).

A storage engine is a replaceable implementation detail. The normative format
is the logical state and the journal, not any engine's on-disk layout.

No adapter exists yet.
