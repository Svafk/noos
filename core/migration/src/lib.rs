//! PAS migration rules, as drafted in `specification/PAS-0003.md`: what a
//! source appends to suspend an agent, what a destination checks before it
//! accepts a package, how it brings the journal into its own store, how it
//! reconciles the intents that have no result, and what becomes of each
//! grant.
//!
//! - [`suspend`]: the checkpoint and the lease transfer (steps 3 and 4);
//! - [`accept`]: the package verified, then the three rules of step 9;
//! - [`import`]: the verified journal written into an empty store;
//! - [`reconcile`]: one decision per open intent, by its class (step 13);
//! - [`rebind`]: one disposition per grant (steps 5 and 12), and the bound
//!   of a carried grant by what the destination's environment offers.
//!
//! Every function here is pure or reaches storage only through the
//! journal's `Store` trait. Nothing is called, sent or read from a clock:
//! the runtime does that, and passes in what it learned. Two runtimes that
//! apply these functions to the same inputs reach the same decisions.
//!
//! The crate is `no_std` and needs an allocator.

#![no_std]

extern crate alloc;

pub mod accept;
pub mod import;
pub mod rebind;
pub mod reconcile;
pub mod suspend;

pub use accept::{Accepted, accept};
pub use import::import;
pub use rebind::{bound, rebind};
pub use reconcile::{Absent, Decision, decide, reconcile};
pub use suspend::{Suspended, suspend};
