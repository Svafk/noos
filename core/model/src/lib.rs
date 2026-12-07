//! PAS state model.
//!
//! The closed, versioned schema of the state that a PAS migration carries,
//! as specified in `specification/PAS-0001.md`.
//!
//! The crate is `no_std`. The shared [`primitives`] and the strict decoder in
//! [`codec`] never allocate; the state types own strings and lists and are
//! available with the `alloc` feature, which is on by default.

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "alloc")]
pub mod agent;
#[cfg(feature = "alloc")]
pub mod agreement;
#[cfg(feature = "alloc")]
pub mod authority;
#[cfg(feature = "alloc")]
pub mod check;
pub mod codec;
#[cfg(feature = "alloc")]
pub mod effect;
#[cfg(feature = "alloc")]
pub mod memory;
pub mod primitives;
#[cfg(feature = "alloc")]
pub mod state;
#[cfg(feature = "alloc")]
pub mod task;
#[cfg(feature = "alloc")]
pub mod value;

#[cfg(feature = "alloc")]
pub use agreement::{AgreementRule, Record};
#[cfg(feature = "alloc")]
pub use check::IntegrityRule;
#[cfg(feature = "alloc")]
pub use state::{State, StateError};
#[cfg(feature = "alloc")]
pub use value::Value;

pub use codec::{StrictError, decode_strict};
pub use primitives::{
    AgentId, Digest, EffectClass, IdempotencyKey, JournalSeq, Portability, Timestamp,
};

/// The version of the schema this crate implements.
pub const SCHEMA_VERSION: u32 = 2;
