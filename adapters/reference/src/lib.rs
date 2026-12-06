//! The PAS reference runtime.
//!
//! It runs the agent of the procurement scenario
//! (`examples/enterprise-procurement`) against the test world of
//! `pas-conformance-testbed`, and migrates it from one process to another
//! in the order of `specification/PAS-0003.md`.
//!
//! - [`keys`]: the agent's genesis, the keys of a node and the artefact the
//!   state names;
//! - [`scenario`]: what the agent is deployed with, what the scripted model
//!   says, and how each entry changes the state;
//! - [`node`]: one runtime instance: its journal on Stoolap, its lease, its
//!   calls to the testbed, and the source and destination halves of a
//!   migration;
//! - [`files`]: files written so that a crash leaves either the old content
//!   or the new one.
//!
//! The binary `pas-node` wraps [`node`] in the command line of [`cli`]. There is no
//! model: the next step comes from `enterprise_procurement::next_action`,
//! and what the model would say comes from the scenario's journal.

pub mod cli;
pub mod files;
pub mod keys;
pub mod node;
pub mod scenario;
