# Core

The reference implementation of PAS in Rust. Each subdirectory is a crate.

Crates here build without `std` and reach storage only through a trait; CI
builds them for a bare-metal target to keep that true.

| Crate | Content | Status |
| --- | --- | --- |
| `journal/` (`pas-journal`) | Single-writer, signed, hash-linked, append-only log | Skeleton |
