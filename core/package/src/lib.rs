//! PAS package: a signed, encrypted bundle of an agent's state and journal
//! for one destination, as specified in `specification/PAS-0002.md`.
//!
//! - [`seal`] builds a package and checks it as the destination will;
//! - [`open`] decrypts and verifies one, step by step, and returns its
//!   content only if every step succeeds;
//! - [`format`] is the byte layout;
//! - [`records`] reads the content of journal entries as the state model
//!   does, so that a state can be compared with its journal.
//!
//! Accepting a package executes nothing: no model is called, no tool is
//! called, and extensions are carried without being read. A package holds
//! no credential; grants in the state refer to credentials by issuer and
//! name.
//!
//! The crate is `no_std` and needs an allocator. Randomness for the package
//! identifier and the encryption comes from the caller.

#![no_std]

extern crate alloc;

pub mod format;
pub mod open;
pub mod records;
pub mod seal;

pub use format::{Destination, Manifest, SectionKind};
pub use open::{Expect, Verified, open};
pub use seal::{Contents, seal};
