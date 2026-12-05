//! Shared tests for storage adapters.
//!
//! Every adapter implements [`Store`] and must behave the same. This crate
//! holds what an adapter's tests check:
//!
//! - [`check_contract`]: the rules of the storage trait, run against a
//!   fresh store;
//! - [`fill_with_vectors`] and [`fill_synthetic`]: journals to write;
//! - [`export_digest`]: the SHA-256 of the logical content of a store, the
//!   value by which two adapters are shown to hold the same journal.

use core::fmt::Debug;

use ed25519_dalek::SigningKey;
use pas_journal::chain::{MAX_ENTRY_LEN, Position};
use pas_journal::envelope::Signer;
use pas_journal::journal::{Journal, verify};
use pas_journal::store::{Index, Store};
use pas_model::{AgentId, Digest, EffectClass, IdempotencyKey, Timestamp};
use sha2::{Digest as _, Sha256};

/// The published journal test vectors, in order.
const VALID: &str = include_str!("../../../specification/vectors/journal/valid.txt");

/// The agent of the published vectors: `00 01 … 1f`.
pub const VECTOR_AGENT: AgentId = AgentId([
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
]);

/// The first writer of the published vectors and of the synthetic journal.
pub fn first_writer() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

/// The genesis position of the published vectors.
pub fn vector_genesis() -> Position {
    Position::genesis(VECTOR_AGENT, Signer::public_key(&first_writer()), 1)
}

/// The signed entries of the published valid journal, in order.
pub fn vectors() -> Vec<Vec<u8>> {
    VALID
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let hex = line.split_whitespace().nth(1).expect("<name> <hex>");
            unhex(hex)
        })
        .collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hexadecimal"))
        .collect()
}

/// Appends the published valid journal to an empty store, checking every
/// entry against the chain on the way, and returns the position after it.
pub fn fill_with_vectors<S: Store>(store: &mut S) -> Position
where
    S::Error: Debug,
{
    let mut position = vector_genesis();
    for (seq, bytes) in (0u64..).zip(vectors()) {
        let sealed = position.accept(&bytes).expect("a published valid entry");
        store
            .append(seq, &bytes, &Index::of(&sealed))
            .expect("append");
    }
    position
}

/// The agent of the synthetic journal.
pub const SYNTHETIC_AGENT: AgentId = AgentId([0x5a; 32]);

/// The genesis position of the synthetic journal.
pub fn synthetic_genesis() -> Position {
    Position::genesis(SYNTHETIC_AGENT, Signer::public_key(&first_writer()), 1)
}

/// `{0: "hello"}`, a placeholder content.
const CONTENT: &[u8] = &[0xa1, 0x00, 0x65, b'h', b'e', b'l', b'l', b'o'];

/// Writes a synthetic journal of `rounds` rounds into `store` through
/// [`Journal::append`]. Each round is a message, an action intent and its
/// result. Signatures are deterministic, so the same `rounds` gives the
/// same bytes in every store. Returns the position after the last entry.
pub fn fill_synthetic<S: Store>(store: S, rounds: u32) -> (S, Position)
where
    S::Error: Debug,
{
    use pas_journal::entry::Body;

    let signer = first_writer();
    let mut journal = Journal::create(store, synthetic_genesis()).expect("empty store");
    let mut scratch = vec![0u8; MAX_ENTRY_LEN];
    let mut out = vec![0u8; MAX_ENTRY_LEN];
    for round in 0..rounds {
        let at = Timestamp(1_800_000_000_000 + u64::from(round));
        journal
            .append(&signer, at, Body::Message(CONTENT), &mut scratch, &mut out)
            .expect("message");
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
    }
    let position = *journal.position();
    (journal.into_store(), position)
}

/// The SHA-256 of the logical content of a store: for every entry in
/// sequence order, its length as four big-endian bytes followed by its
/// signed bytes.
///
/// Two stores that hold the same journal have the same export digest,
/// whatever the engine.
pub fn export_digest<S: Store>(store: &S) -> Digest
where
    S::Error: Debug,
{
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; MAX_ENTRY_LEN];
    let length = store.len().expect("len");
    for seq in 0..length {
        let bytes = store
            .read(seq, &mut buffer)
            .expect("read")
            .expect("an entry below len");
        let size = u32::try_from(bytes.len()).expect("entry length");
        hasher.update(size.to_be_bytes());
        hasher.update(bytes);
    }
    Digest(hasher.finalize().into())
}

/// Verifies the whole journal in `store` from `genesis` against the known
/// position `known`.
pub fn verify_against<S: Store>(store: &S, genesis: Position, known: &Position)
where
    S::Error: Debug,
{
    let mut buffer = vec![0u8; MAX_ENTRY_LEN];
    let reached = verify(store, genesis, Some(known), &mut buffer).expect("a valid journal");
    assert_eq!(reached, *known);
}

/// Checks the rules of the storage trait on a fresh, empty store:
///
/// - an empty store has length 0 and holds no entry 0;
/// - an append at any sequence number other than the length fails and
///   leaves the store as it was;
/// - appended bytes are read back unchanged, and nothing is read past the
///   end;
/// - an entry is never overwritten.
pub fn check_contract<S: Store>(mut store: S) -> S
where
    S::Error: Debug,
{
    let mut buffer = vec![0u8; MAX_ENTRY_LEN];
    assert_eq!(store.len().expect("len"), 0);
    assert!(store.is_empty().expect("is_empty"));
    assert!(store.read(0, &mut buffer).expect("read").is_none());

    let entries = vectors();
    let mut position = vector_genesis();
    let first = position.accept(&entries[0]).expect("valid");
    let index = Index::of(&first);

    // A gap is refused, and nothing is stored.
    assert!(store.append(1, &entries[0], &index).is_err());
    assert_eq!(store.len().expect("len"), 0);
    assert!(store.read(1, &mut buffer).expect("read").is_none());

    store.append(0, &entries[0], &index).expect("append 0");
    assert_eq!(store.len().expect("len"), 1);

    // An overwrite is refused, and the stored entry is unchanged.
    assert!(store.append(0, &entries[1], &index).is_err());
    assert_eq!(store.len().expect("len"), 1);
    assert_eq!(
        store.read(0, &mut buffer).expect("read").expect("entry 0"),
        &entries[0][..]
    );

    // A gap after the first entry is refused too.
    assert!(store.append(2, &entries[1], &index).is_err());
    assert_eq!(store.len().expect("len"), 1);

    for (seq, bytes) in (1u64..).zip(&entries[1..]) {
        let sealed = position.accept(bytes).expect("valid");
        store
            .append(seq, bytes, &Index::of(&sealed))
            .expect("append");
    }
    let length = store.len().expect("len");
    assert_eq!(length, entries.len() as u64);
    for (seq, bytes) in (0u64..).zip(&entries) {
        assert_eq!(
            store.read(seq, &mut buffer).expect("read").expect("entry"),
            &bytes[..]
        );
    }
    assert!(store.read(length, &mut buffer).expect("read").is_none());
    assert!(store.read(u64::MAX, &mut buffer).expect("read").is_none());
    verify_against(&store, vector_genesis(), &position);
    store
}

/// A store in memory, growable, for comparing adapters with a reference.
#[derive(Debug, Default, Clone)]
pub struct VecStore {
    entries: Vec<Vec<u8>>,
}

/// Why a [`VecStore`] failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VecError {
    /// The entry is not the next in sequence.
    NotNext,
    /// The buffer given to `read` is smaller than the entry.
    BufferTooSmall,
}

impl Store for VecStore {
    type Error = VecError;

    fn len(&self) -> Result<u64, VecError> {
        Ok(self.entries.len() as u64)
    }

    fn read<'b>(&self, seq: u64, buffer: &'b mut [u8]) -> Result<Option<&'b [u8]>, VecError> {
        let Some(entry) = usize::try_from(seq)
            .ok()
            .and_then(|seq| self.entries.get(seq))
        else {
            return Ok(None);
        };
        let target = buffer
            .get_mut(..entry.len())
            .ok_or(VecError::BufferTooSmall)?;
        target.copy_from_slice(entry);
        Ok(Some(target))
    }

    fn append(&mut self, seq: u64, bytes: &[u8], _: &Index) -> Result<(), VecError> {
        if seq != self.entries.len() as u64 {
            return Err(VecError::NotNext);
        }
        self.entries.push(bytes.to_vec());
        Ok(())
    }
}
