//! The migration cases of the conformance suite: one migration of the
//! procurement agent between two runtime processes (PAS-0003), and the cases
//! that follow from it.
//!
//! The cases are in `tests/migration.rs`. Each starts a source and a
//! destination node as separate processes and serves both from the testbed
//! (`pas-conformance-testbed`) in the test process: lease authority, fencing
//! gateway, fake ERP, effect ledger, approver and one clock. The node is the
//! binary `migration-node` of this package, the reference runtime's command
//! line; with `PAS_NODE` set to a program that speaks the same command line
//! and wire format, the cases run against that program instead.
