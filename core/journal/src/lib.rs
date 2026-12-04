//! PAS journal core.
//!
//! The journal is the source of truth for an agent's execution state: a
//! single-writer, signed, hash-linked, append-only log. This crate is
//! `no_std` and reaches storage only through a trait.
//!
//! Nothing is implemented yet; the crate exists so that the workspace and
//! its `no_std` build are checked from the first commit.

#![no_std]
