//! `pas-node`: one runtime instance of the reference runtime. The command
//! line is described in [`pas_runtime_reference::cli`].

use std::process::ExitCode;

fn main() -> ExitCode {
    pas_runtime_reference::cli::main()
}
