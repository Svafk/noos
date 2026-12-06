//! PAS journal core.
//!
//! The journal is the source of truth for an agent's execution state: a
//! single-writer, signed, hash-linked, append-only log. This crate is
//! `no_std`, does not allocate, and reaches storage only through a trait.
//!
//! It implements `specification/journal.md`:
//!
//! - [`cbor`]: the deterministic CBOR subset in which everything that is
//!   hashed or signed is encoded (the `pas-cbor` crate, re-exported);
//! - [`envelope`]: the signature envelope, a restricted profile of
//!   `COSE_Sign1` with Ed25519;
//! - [`entry`]: the common header and the eight kinds of entry;
//! - [`certificate`]: certificates of the lease authority, by which a
//!   writer continues a journal after an abort or a takeover;
//! - [`chain`]: the rule by which one signed entry continues a journal;
//! - [`store`]: the storage trait, and a fixed-capacity store in memory;
//! - [`journal`]: verifying a stored journal and appending to it.
//!
//! With the `std` feature, `dump` exports verified entries as JSON Lines
//! for reading. The export is not normative.
//!
//! The lease authority itself, which decides who holds the lease, is the
//! `pas-lease` crate (`specification/ownership.md`).

#![no_std]

#[cfg(feature = "std")]
extern crate std;

pub mod certificate;
pub mod chain;
#[cfg(feature = "std")]
pub mod dump;
pub mod entry;
pub mod envelope;
pub mod journal;
pub mod store;

pub use pas_cbor as cbor;
