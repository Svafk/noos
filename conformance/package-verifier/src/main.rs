//! `pas-verify-package`: accepts or refuses one PAS package.
//!
//! ```text
//! pas-verify-package --package F --agent HEX32 --writer HEX32 --epoch N
//!                    --signing HEX32 --secret HEX32
//!                    [--authority HEX32] [--known SEQ,PREV,EPOCH,WRITER]
//! ```
//!
//! `--agent`, `--writer` and `--epoch` are the genesis of the agent's
//! journal; `--signing` and `--secret` are the destination's Ed25519 public
//! key and X25519 private key; `--known` is the position the journal is
//! known to have reached, with `PREV` and `WRITER` in hexadecimal.
//!
//! Prints `accepted ...` or `refused at step N: rule` on standard output.
//! Exit status: 0 accepted; 2 refused; 1 the file could not be read; 64 bad
//! arguments.

use std::collections::BTreeMap;
use std::process::ExitCode;

use pas_package_verifier::{Anchors, Head, verify};

const USAGE: &str = "usage: pas-verify-package --package F --agent HEX32 --writer HEX32 --epoch N \
--signing HEX32 --secret HEX32 [--authority HEX32] [--known SEQ,PREV,EPOCH,WRITER]";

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

fn known(text: &str) -> Option<Head> {
    let parts: Vec<&str> = text.split(',').collect();
    let [seq, prev, epoch, writer] = parts.as_slice() else {
        return None;
    };
    Some(Head {
        seq: seq.parse().ok()?,
        prev: unhex(prev)?,
        epoch: epoch.parse().ok()?,
        writer: unhex(writer)?,
    })
}

fn parse(arguments: &[String]) -> Result<(String, Anchors), String> {
    let mut map = BTreeMap::new();
    let mut rest = arguments.iter();
    while let Some(name) = rest.next() {
        let name = name
            .strip_prefix("--")
            .ok_or_else(|| format!("unexpected {name}"))?;
        let value = rest
            .next()
            .ok_or_else(|| format!("--{name} has no value"))?;
        map.insert(name.to_owned(), value.clone());
    }
    let text = |name: &str| {
        map.get(name)
            .map(String::as_str)
            .ok_or_else(|| format!("--{name} is missing"))
    };
    let key = |name: &str| {
        unhex::<32>(text(name)?).ok_or_else(|| format!("--{name} is not 32 bytes in hexadecimal"))
    };
    let anchors = Anchors {
        agent: key("agent")?,
        writer: key("writer")?,
        epoch: text("epoch")?
            .parse()
            .map_err(|_| "--epoch is not a number".to_owned())?,
        authority: map
            .contains_key("authority")
            .then(|| key("authority"))
            .transpose()?,
        signing: key("signing")?,
        secret: key("secret")?,
        known: map
            .get("known")
            .map(|text| {
                known(text).ok_or_else(|| "--known is not SEQ,PREV,EPOCH,WRITER".to_owned())
            })
            .transpose()?,
    };
    Ok((text("package")?.to_owned(), anchors))
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let (path, anchors) = match parse(&arguments) {
        Ok(parsed) => parsed,
        Err(why) => {
            eprintln!("pas-verify-package: {why}\n{USAGE}");
            return ExitCode::from(64);
        }
    };
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("pas-verify-package: cannot read {path}: {error}");
            return ExitCode::from(1);
        }
    };
    match verify(&bytes, &anchors) {
        Ok(accepted) => {
            println!(
                "accepted: {} entries, head seq {} epoch {}, {} artefacts, {} extensions carried and not read",
                accepted.entries,
                accepted.head.seq,
                accepted.head.epoch,
                accepted.artefacts,
                accepted.extensions.len()
            );
            ExitCode::SUCCESS
        }
        Err(refusal) => {
            println!("{refusal}");
            ExitCode::from(2)
        }
    }
}
