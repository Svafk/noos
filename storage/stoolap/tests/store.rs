//! The Stoolap store against the storage contract and across a reopen,
//! and the same journal in Stoolap and in memory.

use std::path::PathBuf;

use pas_journal::store::{Index, MemoryStore, Store};
use pas_storage_stoolap::{Error, StoolapStore};
use pas_storage_testkit as kit;

fn fresh(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("pas-storage-stoolap-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn keeps_the_storage_contract() {
    let path = fresh("contract").join("db");
    kit::check_contract(StoolapStore::open(&path).unwrap())
        .close()
        .unwrap();
}

#[test]
fn a_journal_survives_close_and_reopen() {
    let path = fresh("reopen").join("db");
    let mut store = StoolapStore::open(&path).unwrap();
    let known = kit::fill_with_vectors(&mut store);
    store.close().unwrap();

    let store = StoolapStore::open(&path).unwrap();
    kit::verify_against(&store, kit::vector_genesis(), &known);
    assert_eq!(store.len().unwrap(), kit::vectors().len() as u64);
    store.close().unwrap();
}

#[test]
fn a_refused_append_reports_the_length() {
    let path = fresh("refused").join("db");
    let mut store = StoolapStore::open(&path).unwrap();
    kit::fill_with_vectors(&mut store);
    let entries = kit::vectors();
    let mut position = kit::vector_genesis();
    let first = position.accept(&entries[0]).unwrap();
    let error = store
        .append(3, &entries[0], &Index::of(&first))
        .unwrap_err();
    assert!(
        matches!(error, Error::NotNext { seq: 3, len: 9 }),
        "{error}"
    );
    store.close().unwrap();
}

#[test]
fn a_small_buffer_is_reported() {
    let path = fresh("buffer").join("db");
    let mut store = StoolapStore::open(&path).unwrap();
    kit::fill_with_vectors(&mut store);
    let mut small = [0u8; 8];
    assert!(matches!(
        store.read(0, &mut small),
        Err(Error::BufferTooSmall)
    ));
    store.close().unwrap();
}

/// The same journal, written through `Journal::append` into Stoolap and into
/// a store in memory, has the same logical export in both, also after
/// Stoolap is closed and opened again.
#[test]
fn the_same_journal_exports_the_same_bytes_in_stoolap_and_in_memory() {
    const ROUNDS: u32 = 200;
    let path = fresh("same").join("db");

    let (memory, known) = kit::fill_synthetic(kit::VecStore::default(), ROUNDS);
    let (stoolap, from_stoolap) = kit::fill_synthetic(StoolapStore::open(&path).unwrap(), ROUNDS);
    assert_eq!(from_stoolap, known);

    let expected = kit::export_digest(&memory);
    assert_eq!(kit::export_digest(&stoolap), expected);
    stoolap.close().unwrap();

    let stoolap = StoolapStore::open(&path).unwrap();
    assert_eq!(stoolap.len().unwrap(), u64::from(ROUNDS) * 3);
    assert_eq!(kit::export_digest(&stoolap), expected);
    kit::verify_against(&stoolap, kit::synthetic_genesis(), &known);
    stoolap.close().unwrap();
}

/// The published vectors give the same export in Stoolap as in the
/// journal's own reference store, `MemoryStore`.
#[test]
fn the_published_vectors_export_the_same_bytes_as_the_reference_store() {
    let path = fresh("vectors").join("db");
    let mut stoolap = StoolapStore::open(&path).unwrap();
    let mut reference = MemoryStore::<8192, 16>::new();
    kit::fill_with_vectors(&mut stoolap);
    kit::fill_with_vectors(&mut reference);
    assert_eq!(kit::export_digest(&stoolap), kit::export_digest(&reference));
    stoolap.close().unwrap();
}
