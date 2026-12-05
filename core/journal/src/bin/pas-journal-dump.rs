//! Verifies a journal and prints it as JSON Lines.
//!
//! ```text
//! pas-journal-dump <journal> <writer> <epoch> < entries.hex
//! ```
//!
//! `journal` is the agent identifier and `writer` the public key of the
//! first writer, both as 64 hexadecimal digits; `epoch` is the first epoch.
//! Together they are the genesis position the journal is verified from.
//! Standard input holds the signed entries in order, one per line, in
//! hexadecimal. Empty lines and lines starting with `#` are skipped.
//!
//! The whole journal is verified before anything is printed; a journal that
//! is not valid ends the run with an error and no output. The output is a
//! reading aid and is not normative.

use std::convert::Infallible;
use std::io::{self, BufRead, Write};
use std::process::ExitCode;

use pas_journal::chain::{MAX_ENTRY_LEN, Position};
use pas_journal::dump::write_entry;
use pas_journal::journal::verify;
use pas_journal::store::{Index, Store};
use pas_model::AgentId;

/// The entries read from standard input. Nothing is appended to it.
struct Entries(Vec<Vec<u8>>);

impl Store for Entries {
    type Error = Infallible;

    fn len(&self) -> Result<u64, Infallible> {
        Ok(self.0.len() as u64)
    }

    fn read<'b>(&self, seq: u64, buffer: &'b mut [u8]) -> Result<Option<&'b [u8]>, Infallible> {
        let entry = usize::try_from(seq).ok().and_then(|seq| self.0.get(seq));
        // An entry longer than the buffer is cut, and is then rejected for
        // what it is: not a signed entry.
        Ok(entry.map(|entry| {
            let length = entry.len().min(buffer.len());
            buffer[..length].copy_from_slice(&entry[..length]);
            &buffer[..length]
        }))
    }

    fn append(&mut self, _: u64, _: &[u8], _: &Index) -> Result<(), Infallible> {
        unreachable!("the dump tool does not write")
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("pas-journal-dump: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [journal, writer, epoch] = arguments.as_slice() else {
        return Err("usage: pas-journal-dump <journal> <writer> <epoch> < entries.hex".into());
    };
    let journal: [u8; 32] = unhex(journal)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or("journal must be 64 hexadecimal digits")?;
    let writer: [u8; 32] = unhex(writer)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or("writer must be 64 hexadecimal digits")?;
    let epoch: u64 = epoch.parse().map_err(|_| "epoch must be an integer")?;
    let genesis = Position::genesis(AgentId(journal), writer, epoch);

    let mut entries = Entries(Vec::new());
    for (number, line) in io::stdin().lock().lines().enumerate() {
        let line = line.map_err(|error| error.to_string())?;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bytes = unhex(line).ok_or_else(|| format!("line {}: not hexadecimal", number + 1))?;
        entries.0.push(bytes);
    }

    let mut buffer = vec![0u8; MAX_ENTRY_LEN + 1];
    verify(&entries, genesis, None, &mut buffer).map_err(|error| error.to_string())?;

    // The journal is valid; walk it again to print it.
    let mut out = io::stdout().lock();
    let mut position = genesis;
    for bytes in &entries.0 {
        let sealed = position.accept(bytes).map_err(|error| error.to_string())?;
        write_entry(&mut out, &sealed).map_err(|error| error.to_string())?;
    }
    out.flush().map_err(|error| error.to_string())
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).ok())
        .collect()
}
