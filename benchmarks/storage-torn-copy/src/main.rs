//! Torn copy probe: copies a journal store while a writer is appending to
//! it, opens the copy, verifies the journal it holds, and prints one line
//! per trial as a Markdown table.
//!
//! ```text
//! pas-storage-torn-copy <workdir> [trials]
//! ```
//!
//! A copy taken during a write is what a careless backup, a file sync or a
//! migration that copies the store directory produces. The question is
//! whether such a copy can be taken for a valid journal that is not a
//! prefix of the real one. It must not be: the journal verifies every entry
//! it reads, so a copy either fails to open, fails verification, or holds a
//! valid prefix.

use std::fmt::Debug;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use std::{env, fs, process, thread};

use pas_journal::chain::MAX_ENTRY_LEN;
use pas_journal::entry::Body;
use pas_journal::journal::{Journal, verify};
use pas_journal::store::Store;
use pas_model::{Digest, EffectClass, IdempotencyKey, Timestamp};
use pas_storage_stoolap::StoolapStore;
use pas_storage_testkit as kit;

/// Entries the writer appends in one trial.
const ENTRIES: u64 = 900;
const CONTENT: &[u8] = &[0xa1, 0x00, 0x65, b'h', b'e', b'l', b'l', b'o'];

/// Appends `ENTRIES` entries, counting them in `written`.
fn write_journal<S: Store>(store: S, written: &AtomicU64) -> S
where
    S::Error: Debug,
{
    let signer = kit::first_writer();
    let mut journal = Journal::create(store, kit::synthetic_genesis()).expect("empty store");
    let mut scratch = vec![0u8; MAX_ENTRY_LEN];
    let mut out = vec![0u8; MAX_ENTRY_LEN];
    let mut round = 0u32;
    while journal.position().seq < ENTRIES {
        let at = Timestamp(1_800_000_000_000 + u64::from(round));
        let mut key = [0u8; 16];
        key[..4].copy_from_slice(&round.to_be_bytes());
        let key = IdempotencyKey(key);
        let intent = journal
            .append(
                &signer,
                at,
                Body::ActionIntent {
                    key,
                    class: EffectClass::Idempotent,
                    call: CONTENT,
                },
                &mut scratch,
                &mut out,
            )
            .expect("intent");
        written.store(journal.position().seq, Ordering::SeqCst);
        journal
            .append(
                &signer,
                at,
                Body::ActionResult {
                    key,
                    intent: intent.seq,
                    intent_digest: intent.digest,
                    result: CONTENT,
                },
                &mut scratch,
                &mut out,
            )
            .expect("result");
        written.store(journal.position().seq, Ordering::SeqCst);
        journal
            .append(&signer, at, Body::Message(CONTENT), &mut scratch, &mut out)
            .expect("message");
        written.store(journal.position().seq, Ordering::SeqCst);
        round += 1;
    }
    journal.into_store()
}

/// Copies every file under `from` to `to`, one after another, as a plain
/// file copy does.
fn copy_tree(from: &Path, to: &Path) -> std::io::Result<u64> {
    fs::create_dir_all(to)?;
    let mut bytes = 0;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            bytes += copy_tree(&entry.path(), &target)?;
        } else {
            bytes += fs::copy(entry.path(), &target)?;
        }
    }
    Ok(bytes)
}

/// What a copy turned out to hold.
enum Outcome {
    OpenFailed(String),
    VerifyFailed(String),
    /// A valid journal of this many entries, equal to the source's prefix.
    Prefix(u64),
    /// A valid journal that is not a prefix of the source. Must not happen.
    NotAPrefix(u64),
}

/// The export digest of the first `count` entries of `store`.
fn prefix_digest<S: Store>(store: &S, count: u64) -> Digest
where
    S::Error: Debug,
{
    let mut prefix = kit::VecStore::default();
    let mut buffer = vec![0u8; MAX_ENTRY_LEN];
    let mut position = kit::synthetic_genesis();
    for seq in 0..count {
        let bytes = store.read(seq, &mut buffer).expect("read").expect("entry");
        let sealed = position.accept(bytes).expect("valid");
        prefix
            .append(seq, bytes, &pas_journal::store::Index::of(&sealed))
            .expect("append");
    }
    kit::export_digest(&prefix)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Opens a copy, verifies the journal in it, and prints one line: the
/// number of entries and the export digest, or why it was refused. Runs in
/// a process of its own, so that what the engine writes to standard error
/// while it recovers the copy can be attributed to this copy.
fn examine_here<S: Store>(opened: Result<S, String>) -> String
where
    S::Error: Debug,
{
    let copy = match opened {
        Ok(copy) => copy,
        Err(error) => return format!("open-refused {}", cell(&error)),
    };
    let mut buffer = vec![0u8; MAX_ENTRY_LEN];
    match verify(&copy, kit::synthetic_genesis(), None, &mut buffer) {
        Err(error) => format!("verify-refused {}", cell(&format!("{error:?}"))),
        Ok(position) => format!(
            "valid {} {}",
            position.seq,
            hex(&kit::export_digest(&copy).0)
        ),
    }
}

/// Examines `dir` in a child process and judges what it found against the
/// source journal. Returns the outcome and what the engine wrote to
/// standard error.
fn examine<R: Store>(engine: &str, dir: &Path, source: &R) -> Result<(Outcome, String), String>
where
    R::Error: Debug,
{
    let program = env::current_exe().map_err(|e| e.to_string())?;
    let output = process::Command::new(program)
        .arg("examine")
        .arg(engine)
        .arg(dir)
        .output()
        .map_err(|e| e.to_string())?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" / ");
    if !output.status.success() {
        return Err(format!("examine failed: {stdout} {stderr}"));
    }
    let outcome = match stdout.split_once(' ') {
        Some(("open-refused", why)) => Outcome::OpenFailed(why.to_string()),
        Some(("verify-refused", why)) => Outcome::VerifyFailed(why.to_string()),
        Some(("valid", rest)) => {
            let (count, digest) = rest.split_once(' ').ok_or("bad examine output")?;
            let found: u64 = count.parse().map_err(|_| "bad entry count")?;
            if digest == hex(&prefix_digest(source, found).0) {
                Outcome::Prefix(found)
            } else {
                Outcome::NotAPrefix(found)
            }
        }
        _ => return Err(format!("bad examine output: {stdout}")),
    };
    Ok((outcome, stderr))
}

/// The total size of the files under `dir`.
fn tree_size(dir: &Path) -> u64 {
    let mut total = 0;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let Ok(entries) = fs::read_dir(&current) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                total += entry.metadata().map(|m| m.len()).unwrap_or(0);
            }
        }
    }
    total
}

/// The write-ahead log of a copied store: the largest of Stoolap's
/// `wal*.log` files.
fn find_wal(dir: &Path) -> Option<std::path::PathBuf> {
    let mut best: Option<(u64, std::path::PathBuf)> = None;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        for entry in fs::read_dir(&current).ok()?.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let is_wal = name.starts_with("wal") && name.ends_with(".log");
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            if is_wal && best.as_ref().is_none_or(|(largest, _)| size > *largest) {
                best = Some((size, path));
            }
        }
    }
    best.map(|(_, path)| path)
}

/// How much is cut from the end of the write-ahead log of a copy.
#[derive(Clone, Copy)]
enum Cut {
    None,
    Bytes(u64),
    Half,
}

impl Cut {
    fn label(self) -> String {
        match self {
            Cut::None => "none".into(),
            Cut::Bytes(n) => format!("last {n} B"),
            Cut::Half => "half".into(),
        }
    }
}

/// Copies `copy` to `variant` and cuts its write-ahead log. Returns the
/// length of the log before and after, or `None` if there is no log or it
/// is too short to cut.
fn cut_variant(copy: &Path, variant: &Path, cut: Cut) -> Result<Option<(u64, u64)>, String> {
    let _ = fs::remove_dir_all(variant);
    copy_tree(copy, variant).map_err(|e| e.to_string())?;
    let Some(wal) = find_wal(variant) else {
        return Ok(None);
    };
    let length = fs::metadata(&wal).map_err(|e| e.to_string())?.len();
    let kept = match cut {
        Cut::None => length,
        Cut::Bytes(n) if n < length => length - n,
        Cut::Bytes(_) => return Ok(None),
        Cut::Half => length / 2,
    };
    let file = fs::OpenOptions::new()
        .write(true)
        .open(&wal)
        .map_err(|e| e.to_string())?;
    file.set_len(kept).map_err(|e| e.to_string())?;
    Ok(Some((length, kept)))
}

fn cell(text: &str) -> String {
    let flat = text.replace('|', "\\|").replace('\n', " ");
    flat.chars().take(160).collect()
}

fn open_stoolap(path: &Path) -> Result<StoolapStore, String> {
    StoolapStore::open(&path.join("db")).map_err(|e| e.to_string())
}

fn trial<S, C>(
    engine: &str,
    number: u32,
    delay: Duration,
    dir: &Path,
    open: fn(&Path) -> Result<S, String>,
    close: C,
) -> Result<bool, String>
where
    S: Store + Send + 'static,
    S::Error: Debug,
    C: Fn(S),
{
    let source = dir.join(format!("{engine}-{number}-source"));
    let copy = dir.join(format!("{engine}-{number}-copy"));
    let _ = fs::remove_dir_all(&source);
    let _ = fs::remove_dir_all(&copy);
    fs::create_dir_all(&source).map_err(|e| e.to_string())?;

    let store = open(&source)?;
    let written = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&written);
    let writer = thread::spawn(move || write_journal(store, &counter));

    thread::sleep(delay);
    let before = written.load(Ordering::SeqCst);
    let started = Instant::now();
    copy_tree(&source, &copy).map_err(|e| e.to_string())?;
    let took = started.elapsed();
    let copied = tree_size(&copy);
    let after = written.load(Ordering::SeqCst);
    let source_store = writer.join().map_err(|_| "writer panicked".to_string())?;

    let mut ok = true;
    let variant = dir.join(format!("{engine}-{number}-variant"));
    for cut in [Cut::None, Cut::Bytes(1), Cut::Bytes(100), Cut::Half] {
        let Some((length, kept)) = cut_variant(&copy, &variant, cut)? else {
            continue;
        };
        let (outcome, engine_said) = examine(engine, &variant, &source_store)?;
        let (result, detail) = match &outcome {
            Outcome::OpenFailed(error) => ("open refused", cell(error)),
            Outcome::VerifyFailed(error) => ("verification refused", cell(error)),
            Outcome::Prefix(found) => ("valid prefix", format!("{found} entries")),
            Outcome::NotAPrefix(found) => {
                ok = false;
                ("NOT A PREFIX", format!("{found} entries"))
            }
        };
        println!(
            "| {engine} | {number} | {} | {before}–{after} | {copied} | {:.1} | {} | {length} → {kept} | {result} | {detail} | {} |",
            delay.as_millis(),
            took.as_secs_f64() * 1000.0,
            cut.label(),
            cell(&engine_said),
        );
        let _ = fs::remove_dir_all(&variant);
    }
    close(source_store);
    let _ = fs::remove_dir_all(&source);
    let _ = fs::remove_dir_all(&copy);
    Ok(ok)
}

fn run(dir: &Path, trials: u32) -> Result<bool, String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    println!(
        "| Engine | Trial | Copy after ms | Entries written while copying | Bytes copied | Copy ms | WAL cut | WAL bytes | Copy holds | Detail | Engine said on open |"
    );
    println!("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |");
    let mut all_ok = true;
    for number in 0..trials {
        let delay = Duration::from_millis(150 + u64::from(number) * 250);
        all_ok &= trial("stoolap", number, delay, dir, open_stoolap, |store| {
            store.close().expect("close")
        })?;
    }
    Ok(all_ok)
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if let [mode, engine, dir] = args.as_slice()
        && mode == "examine"
    {
        let dir = Path::new(dir);
        let line = match engine.as_str() {
            "stoolap" => examine_here(open_stoolap(dir)),
            _ => {
                eprintln!("unknown engine {engine}");
                process::exit(2);
            }
        };
        println!("{line}");
        return;
    }
    let (dir, trials) = match args.as_slice() {
        [dir] => (dir.clone(), 12),
        [dir, trials] => match trials.parse() {
            Ok(trials) => (dir.clone(), trials),
            Err(_) => {
                eprintln!("trials must be a number");
                process::exit(2);
            }
        },
        _ => {
            eprintln!("usage: pas-storage-torn-copy <absolute workdir> [trials]");
            process::exit(2);
        }
    };
    match run(Path::new(&dir), trials) {
        Ok(true) => {}
        Ok(false) => {
            eprintln!("a copy held a valid journal that is not a prefix of the source");
            process::exit(1);
        }
        Err(error) => {
            eprintln!("error: {error}");
            process::exit(1);
        }
    }
}
