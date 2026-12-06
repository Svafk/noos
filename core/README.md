# Core

The reference implementation of PAS in Rust. Each subdirectory is a crate.

Crates here build without `std` and reach storage only through a trait; CI
builds them for a bare-metal target to keep that true.

| Crate | Content | Status |
| --- | --- | --- |
| `cbor/` (`pas-cbor`) | Deterministic CBOR codec for everything that is hashed or signed; does not allocate | Implemented, tested |
| `journal/` (`pas-journal`) | Single-writer, signed, hash-linked, append-only log | Signature envelope, entries, chain, certified lease transfers, storage trait, in-memory store, test vectors; the lease authority is not here |
| `lease/` (`pas-lease`) | Lease authority of `ownership.md`: signed requests, lease record with known head, activation, renewal, handover, abort, takeover, certificates; when a holder may act; the fencing check of a gateway; fork registration, and the attenuation check of a fork's grants (`alloc` feature) | Draft, version 0 |
| `migration/` (`pas-migration`) | Migration rules of PAS-0003, without I/O: suspend (checkpoint and lease transfer), acceptance of a package (handed to this destination, not replayed, newer epoch), import of its journal into an empty store, reconcile decision by effect class, disposition of each grant; needs an allocator | Draft |
| `model/` (`pas-model`) | State model of PAS-0001: closed, versioned schema, strict decoder, integrity rules and agreement of a state with its journal | Draft, schema version 1 |
| `package/` (`pas-package`) | Package of PAS-0002: signed manifest, sections, HPKE encryption for one destination, packer and verifier; needs an allocator | Draft, format version 0 |
