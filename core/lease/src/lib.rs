//! PAS lease authority.
//!
//! An agent has at most one owner at a time: one runtime instance that may
//! append to its journal and act for it. This crate implements
//! `specification/ownership.md`:
//!
//! - [`request`]: the signed requests a runtime or a principal sends to the
//!   authority;
//! - [`authority`]: the lease record of each agent and the rules by which
//!   requests change it, including the certificates by which a journal
//!   continues after an abort or a takeover;
//! - [`holder`]: when an instance that holds the lease may act;
//! - [`gateway`]: the fencing check of a party that issues credentials or
//!   performs effects for the agent;
//! - `fork` (with the `alloc` feature): the check that a fork's grants are
//!   narrowed or divided from its parent's.
//!
//! The journal side of a certified transfer is in `pas-journal`. In this
//! version the authority is one process; it does not allocate and builds
//! without `std`.

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod authority;
#[cfg(feature = "alloc")]
pub mod fork;
pub mod gateway;
pub mod holder;
pub mod request;
