//! The command line of `pas-node`: one runtime instance of the reference
//! runtime. It lives in the library so that a test crate other than this
//! one can build a binary of it (Cargo gives a test the path of a binary of
//! its own package only).
//!
//! ```text
//! pas-node run --dir D --migrate-at POINT --package F --to-sign HEX32
//!              --to-encrypt HEX32 --authority HEX32 --gateway HEX16
//!              --instance HEX16 [--abort]
//! pas-node receive --dir D --package F --seed HEX32 --authority HEX32
//!                  --gateway HEX16 --instance HEX16 [--stop-after accept]
//! ```
//!
//! POINT is `before-approval`, `awaiting-approval` or `during-submission`.
//! The node talks to the testbed over its standard input and output, one
//! length-prefixed frame at a time, and writes what it does to standard
//! error.
//!
//! Exit status: 0 done; 1 failed; 2 the package was refused; 3 a person
//! must decide; 4 the lease authority refused a request; 5 stopped, as asked
//! with `--stop-after accept`, once the acceptance record was journaled and
//! before it was reported to the authority; 64 bad arguments.

use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use crate::keys::Keys;
use crate::node::{self, Config, Failure, MigrateAt, Ran, Received};
use pas_conformance_testbed::wire::Client;
use pas_package::Destination;

const USAGE: &str = "usage: pas-node run --dir D --migrate-at POINT --package F --to-sign HEX32 \
--to-encrypt HEX32 --authority HEX32 --gateway HEX16 --instance HEX16 [--abort]\n       \
pas-node receive --dir D --package F --seed HEX32 --authority HEX32 --gateway HEX16 --instance HEX16 \
[--stop-after accept]";

/// The exit status of a destination that stopped as `--stop-after` asked.
const STOPPED: u8 = 5;

fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != 2 * N || !text.is_ascii() {
        return None;
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

struct Arguments(BTreeMap<String, String>);

impl Arguments {
    fn parse(arguments: &[String]) -> Option<Self> {
        let mut map = BTreeMap::new();
        let mut rest = arguments.iter();
        while let Some(name) = rest.next() {
            let name = name.strip_prefix("--")?;
            if name == "abort" {
                map.insert(name.into(), String::new());
            } else {
                map.insert(name.into(), rest.next()?.clone());
            }
        }
        Some(Self(map))
    }

    fn text(&self, name: &str) -> Result<&str, String> {
        self.0
            .get(name)
            .map(String::as_str)
            .ok_or_else(|| format!("--{name} is missing"))
    }

    fn hex<const N: usize>(&self, name: &str) -> Result<[u8; N], String> {
        unhex(self.text(name)?).ok_or_else(|| format!("--{name} is not {N} bytes in hexadecimal"))
    }

    fn config(&self) -> Result<Config, String> {
        Ok(Config {
            dir: PathBuf::from(self.text("dir")?),
            authority: self.hex("authority")?,
            gateway: self.hex("gateway")?,
            instance: self.hex("instance")?,
        })
    }
}

/// Runs the command named by the process's arguments, talking to the
/// testbed over standard input and output.
pub fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let Some((command, rest)) = arguments.split_first() else {
        eprintln!("{USAGE}");
        return ExitCode::from(64);
    };
    let Some(parsed) = Arguments::parse(rest) else {
        eprintln!("{USAGE}");
        return ExitCode::from(64);
    };
    let client = Client::new(io::stdin().lock(), io::stdout().lock());
    let outcome = match command.as_str() {
        "run" => start_run(&parsed, client),
        "receive" => start_receive(&parsed, client),
        _ => Err(Usage(format!("unknown command {command}"))),
    };
    match outcome {
        Ok(Done::Line(line)) => {
            eprintln!("pas-node {command}: {line}");
            ExitCode::SUCCESS
        }
        Ok(Done::Stopped(line)) => {
            eprintln!("pas-node {command}: {line}");
            ExitCode::from(STOPPED)
        }
        Ok(Done::Failed(failure)) => {
            eprintln!("pas-node {command}: {failure}");
            ExitCode::from(failure.code())
        }
        Err(Usage(why)) => {
            eprintln!("pas-node: {why}\n{USAGE}");
            ExitCode::from(64)
        }
    }
}

/// A wrong command line.
struct Usage(String);

/// What a command came to: a line for standard error, a stop that was asked
/// for, or a failure.
enum Done {
    Line(String),
    Stopped(String),
    Failed(Failure),
}

fn start_run(
    arguments: &Arguments,
    client: Client<io::StdinLock<'static>, io::StdoutLock<'static>>,
) -> Result<Done, Usage> {
    let config = arguments.config().map_err(Usage)?;
    let at = arguments.text("migrate-at").map_err(Usage)?;
    let at = MigrateAt::from_name(at).ok_or_else(|| Usage(format!("no migration point {at}")))?;
    let destination = Destination {
        signing: arguments.hex("to-sign").map_err(Usage)?,
        encryption: arguments.hex("to-encrypt").map_err(Usage)?,
    };
    let package = PathBuf::from(arguments.text("package").map_err(Usage)?);
    let abort = arguments.0.contains_key("abort");
    Ok(
        match node::run(client, config, at, &destination, &package, abort) {
            Ok(Ran::Migrated) => Done::Line("migrated".into()),
            Ok(Ran::AbortedAndFinished) => Done::Line("aborted, finished at the source".into()),
            Err(failure) => Done::Failed(failure),
        },
    )
}

fn start_receive(
    arguments: &Arguments,
    client: Client<io::StdinLock<'static>, io::StdoutLock<'static>>,
) -> Result<Done, Usage> {
    let config = arguments.config().map_err(Usage)?;
    let keys = Keys::from_seed(&arguments.hex("seed").map_err(Usage)?);
    let package = PathBuf::from(arguments.text("package").map_err(Usage)?);
    let stop = match arguments.0.get("stop-after").map(String::as_str) {
        None => false,
        Some("accept") => true,
        Some(other) => return Err(Usage(format!("no stop point {other}"))),
    };
    Ok(match node::receive(client, config, &keys, &package, stop) {
        Ok(Received::Finished) => Done::Line("finished".into()),
        Ok(Received::StoppedAfterAcceptance) => {
            Done::Stopped("stopped after the acceptance record".into())
        }
        Err(failure) => Done::Failed(failure),
    })
}
