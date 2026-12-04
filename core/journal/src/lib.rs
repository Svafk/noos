//! PAS journal core.
//!
//! The journal is the source of truth for an agent's execution state: a
//! single-writer, signed, hash-linked, append-only log. This crate is
//! `no_std`, does not allocate, and reaches storage only through a trait.
//!
//! What exists so far is the encoding layer, specified in
//! `specification/journal.md`:
//!
//! - [`cbor`]: the deterministic CBOR subset in which everything that is
//!   hashed or signed is encoded (the `pas-cbor` crate, re-exported);
//! - [`envelope`]: the signature envelope, a restricted profile of
//!   `COSE_Sign1` with Ed25519.
//!
//! Entry types, the hash chain and the storage trait are not implemented
//! yet.

#![no_std]

pub mod envelope;

pub use pas_cbor as cbor;
