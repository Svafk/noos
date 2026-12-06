//! The command line of `pas-node`: one runtime instance of the reference
//! runtime. It lives in the library so that a test crate other than this
//! one can build a binary of it (Cargo gives a test the path of a binary of
//! its own package only).
//!
//! ```text
//! pas-node run     --dir D --package F --authority HEX32 --gateway HEX16
//!                  --instance HEX16 --migrate-at POINT
//!                  [--to-sign HEX32 --to-encrypt HEX32] [--abort]
//!                  [--stop-after STOP] [--class TOOL=CLASS]
//! pas-node receive --dir D --package F --authority HEX32 --gateway HEX16
//!                  --instance HEX16 --seed HEX32 [--stop-after STOP]
//! pas-node restart --dir D --package F --authority HEX32 --gateway HEX16
//!                  --instance HEX16 [--seed HEX32]
//!                  [--migrate-at POINT --to-sign HEX32 --to-encrypt HEX32]
//!                  [--abort] [--stop-after STOP]
//! ```
//!
//! POINT is `before-approval`, `awaiting-approval`, `during-submission`, or
//! `none` to run the plan to its end without migrating; a point needs
//! `--to-sign` and `--to-encrypt`. STOP is a point of [`Stop`]: `quiescence`,
//! `fence` and `handover` at the source; `store`, `verify`, `import`,
//! `activate`, `accept`, `rebind` and `reconcile` at the destination.
//! `restart` goes on in the directory of a node that stopped or was killed;
//! with `--seed` it is a destination, without it the source.
//! `--class`, given once, declares the effect class of one tool when `run`
//! deploys the agent, in place of the example's: CLASS is `pure-read`,
//! `idempotent`, `compensable` or `at-most-once`. A destination takes every
//! class from the package.
//!
//! The node talks to the testbed over its standard input and output, one
//! length-prefixed frame at a time, and writes what it does to standard
//! error. Its last line there is `outcome: KIND [REASON]`, in words a test
//! can compare: `done migrated`, `done finished`, `done aborted`,
//! `stopped STOP`, `refused RULE` (for example `refused replayed` or
//! `refused head-mismatch`), `needs-human`, `authority REFUSAL`,
//! `superseded` or `failed`.
//!
//! Exit status: 0 done; 1 failed; 2 the package was refused; 3 a person
//! must decide; 4 the lease authority refused a request, or the lease is
//! another instance's; 5 stopped, as asked with `--stop-after`; 64 bad
//! arguments.

use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use crate::keys::Keys;
use crate::node::{self, Config, Finish, MigrateAt, Plan, Stop};
use pas_conformance_testbed::wire::Client;
use pas_model::EffectClass;
use pas_package::Destination;

const USAGE: &str = "usage: pas-node run --dir D --package F --authority HEX32 --gateway HEX16 \
--instance HEX16 --migrate-at POINT [--to-sign HEX32 --to-encrypt HEX32] [--abort] [--stop-after STOP] \
[--class TOOL=CLASS]\n       \
pas-node receive --dir D --package F --authority HEX32 --gateway HEX16 --instance HEX16 \
--seed HEX32 [--stop-after STOP]\n       \
pas-node restart --dir D --package F --authority HEX32 --gateway HEX16 --instance HEX16 \
[--seed HEX32] [--migrate-at POINT --to-sign HEX32 --to-encrypt HEX32] [--abort] [--stop-after STOP]";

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
            classes: Vec::new(),
        })
    }

    fn package(&self) -> Result<PathBuf, String> {
        Ok(PathBuf::from(self.text("package")?))
    }

    fn stop(&self) -> Result<Option<Stop>, String> {
        self.0
            .get("stop-after")
            .map(|name| Stop::from_name(name).ok_or_else(|| format!("no stop point {name}")))
            .transpose()
    }

    fn keys(&self) -> Result<Option<Keys>, String> {
        if !self.0.contains_key("seed") {
            return Ok(None);
        }
        Ok(Some(Keys::from_seed(&self.hex("seed")?)))
    }

    /// The plan of `--migrate-at`, which `run` requires and `restart` may
    /// leave out.
    fn plan(&self, required: bool) -> Result<Plan, String> {
        let abort = self.0.contains_key("abort");
        let at = match self.0.get("migrate-at") {
            None if required => return Err("--migrate-at is missing".into()),
            None => None,
            Some(name) if name == "none" => None,
            Some(name) => Some(
                MigrateAt::from_name(name).ok_or_else(|| format!("no migration point {name}"))?,
            ),
        };
        let migrate = match at {
            None => None,
            Some(at) => Some((
                at,
                Destination {
                    signing: self.hex("to-sign")?,
                    encryption: self.hex("to-encrypt")?,
                },
            )),
        };
        Ok(Plan { migrate, abort })
    }

    /// `--class TOOL=CLASS`, given once.
    fn classes(&self) -> Result<Vec<(String, EffectClass)>, String> {
        let Some(declared) = self.0.get("class") else {
            return Ok(Vec::new());
        };
        let (tool, class) = declared
            .split_once('=')
            .ok_or_else(|| format!("--class {declared} is not TOOL=CLASS"))?;
        let class = match class {
            "pure-read" => EffectClass::PureRead,
            "idempotent" => EffectClass::Idempotent,
            "compensable" => EffectClass::Compensable,
            "at-most-once" => EffectClass::AtMostOnce,
            other => return Err(format!("no effect class {other}")),
        };
        Ok(vec![(tool.into(), class)])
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
        "run" => start(&parsed, |config, stop| {
            let plan = parsed.plan(true)?;
            let package = parsed.package()?;
            Ok(node::run(client, config, plan, &package, stop))
        }),
        "receive" => start(&parsed, |config, stop| {
            let keys = parsed
                .keys()?
                .ok_or_else(|| "--seed is missing".to_string())?;
            let package = parsed.package()?;
            Ok(node::receive(client, config, &keys, &package, stop))
        }),
        "restart" => start(&parsed, |config, stop| {
            let keys = parsed.keys()?;
            let plan = parsed.plan(false)?;
            let package = parsed.package()?;
            Ok(node::restart(
                client,
                config,
                keys.as_ref(),
                plan,
                &package,
                stop,
            ))
        }),
        _ => Err(format!("unknown command {command}")),
    };
    match outcome {
        Ok(Ok(finish)) => {
            eprintln!("pas-node {command}: {finish:?}");
            eprintln!("outcome: {}", finish.outcome());
            ExitCode::SUCCESS
        }
        Ok(Err(failure)) => {
            eprintln!("pas-node {command}: {failure}");
            eprintln!("outcome: {}", failure.outcome());
            ExitCode::from(failure.code())
        }
        Err(why) => {
            eprintln!("pas-node: {why}\n{USAGE}");
            ExitCode::from(64)
        }
    }
}

/// Reads the configuration and the stop point, then runs `command`; a
/// wrong command line is an `Err` of the outer result.
fn start(
    arguments: &Arguments,
    command: impl FnOnce(Config, Option<Stop>) -> Result<Result<Finish, node::Failure>, String>,
) -> Result<Result<Finish, node::Failure>, String> {
    let mut config = arguments.config()?;
    config.classes = arguments.classes()?;
    let stop = arguments.stop()?;
    command(config, stop)
}
