//! The cases of `conformance/catalog.md` bound to the journal that need a
//! storage engine on disk, run against `pas-storage-stoolap`: an earlier
//! version of the store restored after a restart (N-RBK-07), and the
//! writing process killed in the middle of appending (N-FLT-09).
//!
//! The journal is written through the public interface of `pas-journal`
//! and read back only through the `Store` trait: nothing here asks the
//! engine for its own history.

use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::{env, fs};

use pas_conformance_journal::{AGENT_A, AT, CONTENT, VecStore, genesis, intent, result, writer};
use pas_journal::chain::{MAX_ENTRY_LEN, Position};
use pas_journal::entry::Body;
use pas_journal::journal::{self, Journal, verify};
use pas_journal::store::Store;
use pas_model::IdempotencyKey;
use pas_storage_stoolap::StoolapStore;

/// The variable that tells this test binary to run as the writer that
/// N-FLT-09 kills; its value is the store's directory.
const WRITER_DIR: &str = "PAS_CONFORMANCE_KILLED_WRITER_DIR";
/// Rounds the killed writer appends, unless it is killed first.
const WRITER_ROUNDS: u32 = 400;
/// The prefix of the killed writer's report of how many entries the store
/// has taken.
const REPORT: &str = "pas-conformance-appended ";

fn fresh(name: &str) -> PathBuf {
    let dir = env::temp_dir().join(format!(
        "pas-conformance-stoolap-{}-{name}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for item in fs::read_dir(from).unwrap() {
        let item = item.unwrap();
        let target = to.join(item.file_name());
        if item.file_type().unwrap().is_dir() {
            copy_dir(&item.path(), &target);
        } else {
            fs::copy(item.path(), target).unwrap();
        }
    }
}

/// Appends rounds `rounds` of a message, an intent and its result. The
/// signatures are deterministic, so the same rounds give the same bytes in
/// any store.
fn append_rounds<S: Store>(journal: &mut Journal<S>, rounds: std::ops::Range<u32>)
where
    S::Error: core::fmt::Debug,
{
    let signer = writer();
    let mut scratch = vec![0u8; MAX_ENTRY_LEN];
    let mut out = vec![0u8; MAX_ENTRY_LEN];
    for round in rounds {
        journal
            .append(&signer, AT, Body::Message(CONTENT), &mut scratch, &mut out)
            .unwrap();
        let mut key = [0u8; 16];
        key[..4].copy_from_slice(&round.to_be_bytes());
        let key = IdempotencyKey(key);
        let announced = journal
            .append(&signer, AT, intent(key), &mut scratch, &mut out)
            .unwrap();
        journal
            .append(&signer, AT, result(key, &announced), &mut scratch, &mut out)
            .unwrap();
    }
}

/// The journal of `rounds` rounds, in memory.
fn expected(rounds: u32) -> Vec<Vec<u8>> {
    let mut journal = Journal::create(VecStore::default(), genesis(AGENT_A, &writer())).unwrap();
    append_rounds(&mut journal, 0..rounds);
    journal.into_store().entries
}

/// The position reached after the first `count` entries of `entries`.
fn position_after(entries: &[Vec<u8>], count: usize) -> Position {
    let mut position = genesis(AGENT_A, &writer());
    for bytes in &entries[..count] {
        position.accept(bytes).unwrap();
    }
    position
}

fn read_all(store: &StoolapStore) -> Vec<Vec<u8>> {
    let mut buffer = vec![0u8; MAX_ENTRY_LEN];
    (0..store.len().unwrap())
        .map(|seq| store.read(seq, &mut buffer).unwrap().unwrap().to_vec())
        .collect()
}

/// N-RBK-07: after a restart, the store's directory is replaced by a copy
/// taken earlier. Verification reads the journal's entries only. Against
/// the head the lease authority knows, the restored journal is refused as
/// cut; an earlier position is reconstructed from the entries alone.
#[test]
fn n_rbk_07_a_restored_earlier_store_is_refused_against_the_known_head() {
    let dir = fresh("rbk07");
    let live = dir.join("db");
    let earlier = dir.join("db-earlier");
    let mut buffer = vec![0u8; MAX_ENTRY_LEN];

    let mut journal = Journal::create(
        StoolapStore::open(&live).unwrap(),
        genesis(AGENT_A, &writer()),
    )
    .unwrap();
    append_rounds(&mut journal, 0..3);
    let then = *journal.position();
    journal.into_store().close().unwrap();
    copy_dir(&live, &earlier);

    let mut journal = Journal::open(
        StoolapStore::open(&live).unwrap(),
        genesis(AGENT_A, &writer()),
        Some(&then),
        &mut buffer,
    )
    .unwrap();
    append_rounds(&mut journal, 3..6);
    let known = *journal.position();
    journal.into_store().close().unwrap();

    // Twin: the live store, reopened after a restart, verifies to the known
    // head, and every earlier position is reconstructed from its entries.
    let store = StoolapStore::open(&live).unwrap();
    let reached = verify(
        &store,
        genesis(AGENT_A, &writer()),
        Some(&known),
        &mut buffer,
    )
    .unwrap();
    assert_eq!(reached, known);
    let entries = read_all(&store);
    assert_eq!(entries, expected(6));
    assert_eq!(position_after(&entries, then.seq as usize), then);
    store.close().unwrap();

    // The restore: the live directory is replaced by the earlier copy.
    fs::remove_dir_all(&live).unwrap();
    copy_dir(&earlier, &live);
    let store = StoolapStore::open(&live).unwrap();
    // On its own, the restored journal is valid: nothing in it shows that
    // it was rolled back.
    assert_eq!(
        verify(&store, genesis(AGENT_A, &writer()), None, &mut buffer).unwrap(),
        then
    );
    // Against the head the authority knows, it is refused.
    let refusal = verify(
        &store,
        genesis(AGENT_A, &writer()),
        Some(&known),
        &mut buffer,
    )
    .unwrap_err();
    assert!(
        matches!(
            refusal,
            journal::Error::Truncated { known: k, found: f } if k == known.seq && f == then.seq
        ),
        "{refusal:?}"
    );
    assert!(
        Journal::open(
            store,
            genesis(AGENT_A, &writer()),
            Some(&known),
            &mut buffer
        )
        .is_err()
    );
    let _ = fs::remove_dir_all(&dir);
}

/// The writer N-FLT-09 kills. It does nothing unless this test binary was
/// started by that case. After each round it reports on its standard
/// output how many entries the store has taken.
#[test]
fn n_flt_09_killed_writer() {
    let Some(dir) = env::var_os(WRITER_DIR) else {
        return;
    };
    let mut journal = Journal::create(
        StoolapStore::open(Path::new(&dir)).unwrap(),
        genesis(AGENT_A, &writer()),
    )
    .unwrap();
    let mut report = io::stdout();
    for round in 0..WRITER_ROUNDS {
        append_rounds(&mut journal, round..round + 1);
        writeln!(report, "{REPORT}{}", journal.position().seq).unwrap();
        report.flush().unwrap();
    }
    journal.into_store().close().unwrap();
}

/// N-FLT-09: a process appending to the store is killed (`SIGKILL` on
/// Unix) at a different point in each trial: once it has reported a given
/// number of entries, while it goes on appending. On restart the store
/// opens, keeps at least the entries reported before the kill, the journal
/// verifies, it is a prefix of what the writer was writing entry for entry,
/// and the next entry is appended at its head. An entry is one row written
/// in one transaction, so there is no moment between the entry and the
/// head; killing at varied points is what this case can do from outside the
/// process.
#[test]
fn n_flt_09_a_killed_append_leaves_a_valid_prefix() {
    let all = expected(WRITER_ROUNDS);
    let exe = env::current_exe().unwrap();
    let base = fresh("flt09");
    let mut buffer = vec![0u8; MAX_ENTRY_LEN];
    let mut lengths = Vec::new();

    for (trial, threshold) in [1u64, 60, 150, 300, 480, 690, 900, 1110]
        .into_iter()
        .enumerate()
    {
        let dir = base.join(format!("db-{trial}"));
        let mut child = Command::new(&exe)
            .args([
                "--exact",
                "n_flt_09_killed_writer",
                "--test-threads=1",
                "--nocapture",
            ])
            .env(WRITER_DIR, &dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut reported = 0;
        for line in BufReader::new(child.stdout.take().unwrap()).lines() {
            if let Some(count) = line.unwrap().strip_prefix(REPORT) {
                reported = count.parse().unwrap();
                if reported >= threshold {
                    break;
                }
            }
        }
        let _ = child.kill();
        child.wait().unwrap();
        assert!(
            reported >= threshold,
            "trial {trial}: the writer stopped at {reported}"
        );

        let store = StoolapStore::open(&dir).unwrap();
        let found = read_all(&store);
        assert!(found.len() <= all.len());
        assert!(
            found.len() as u64 >= reported,
            "trial {trial}: {reported} reported, {} kept",
            found.len()
        );
        assert_eq!(found, all[..found.len()], "trial {trial}: not a prefix");
        let head = verify(&store, genesis(AGENT_A, &writer()), None, &mut buffer)
            .unwrap_or_else(|error| panic!("trial {trial}: {error:?}"));
        assert_eq!(head, position_after(&all, found.len()));

        // The head is consistent: the journal opens and takes the next
        // entry there.
        let mut journal =
            Journal::open(store, genesis(AGENT_A, &writer()), Some(&head), &mut buffer).unwrap();
        let mut scratch = vec![0u8; MAX_ENTRY_LEN];
        let mut out = vec![0u8; MAX_ENTRY_LEN];
        let appended = journal
            .append(
                &writer(),
                AT,
                Body::Message(CONTENT),
                &mut scratch,
                &mut out,
            )
            .unwrap();
        assert_eq!(appended.seq, head.seq);
        journal.into_store().close().unwrap();
        lengths.push(found.len());
    }
    eprintln!(
        "entries found after each kill, of {}: {lengths:?}",
        all.len()
    );
    // At least one trial was killed in the middle of the journal, not
    // before its first entry or after its last.
    assert!(
        lengths.iter().any(|&n| n > 0 && n < all.len()),
        "no trial was killed mid-journal: {lengths:?}"
    );
    let _ = fs::remove_dir_all(&base);
}
