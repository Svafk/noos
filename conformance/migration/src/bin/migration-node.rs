//! The node the migration cases run against: the reference runtime's
//! `pas-node`, built in this package so that its tests can start it. A test
//! run with `PAS_NODE` set starts that program instead.

use std::process::ExitCode;

fn main() -> ExitCode {
    pas_runtime_reference::cli::main()
}
