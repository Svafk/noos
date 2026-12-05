# Core

The reference implementation of PAS in Rust. Each subdirectory is a crate.

Crates here build without `std` and reach storage only through a trait; CI
builds them for a bare-metal target to keep that true.

| Crate | Content | Status |
| --- | --- | --- |
| `cbor/` (`pas-cbor`) | Deterministic CBOR codec for everything that is hashed or signed; does not allocate | Implemented, tested |
| `journal/` (`pas-journal`) | Single-writer, signed, hash-linked, append-only log | Signature envelope, entries, chain, storage trait, in-memory store, test vectors; ownership rules not yet |
| `model/` (`pas-model`) | State model of PAS-0001: closed, versioned schema, strict decoder, integrity rules and agreement of a state with its journal | Draft, schema version 1 |
