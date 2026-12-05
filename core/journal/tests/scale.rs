//! How verification scales with the length of a journal.
//!
//! The measurement is not part of the normal test run. To take it:
//!
//! ```text
//! cargo test --release -p pas-journal --test scale -- --ignored --nocapture
//! ```
//!
//! The journal measured is the worst case for matching results to intents
//! that the limit on open intents allows: blocks of [`MAX_OPEN_INTENTS`]
//! intents, each followed by their results in the same order, so that the
//! table is full and every intent stays open for a whole block.

use std::time::Instant;

use ed25519_dalek::SigningKey;
use pas_journal::chain::{MAX_ENTRY_LEN, Position};
use pas_journal::entry::Body;
use pas_journal::envelope::Signer;
use pas_journal::journal::{Journal, MAX_OPEN_INTENTS, verify};
use pas_journal::store::{Index, Store};
use pas_model::{AgentId, EffectClass, IdempotencyKey, Timestamp};

const CONTENT: &[u8] = &[0xa1, 0x00, 0x65, b'h', b'e', b'l', b'l', b'o'];

#[derive(Default)]
struct VecStore(Vec<Vec<u8>>);

impl Store for VecStore {
    type Error = ();

    fn len(&self) -> Result<u64, ()> {
        Ok(self.0.len() as u64)
    }

    fn read<'b>(&self, seq: u64, buffer: &'b mut [u8]) -> Result<Option<&'b [u8]>, ()> {
        Ok(self.0.get(seq as usize).map(|entry| {
            buffer[..entry.len()].copy_from_slice(entry);
            &buffer[..entry.len()]
        }))
    }

    fn append(&mut self, seq: u64, bytes: &[u8], _: &Index) -> Result<(), ()> {
        if seq != self.0.len() as u64 {
            return Err(());
        }
        self.0.push(bytes.to_vec());
        Ok(())
    }
}

/// Builds a journal of `entries` entries in blocks of `block` intents
/// followed by their `block` results, and returns the seconds it takes to
/// verify it.
fn measure(entries: usize, block: usize) -> f64 {
    let writer = SigningKey::from_bytes(&[7u8; 32]);
    let genesis = Position::genesis(AgentId([0xa9; 32]), Signer::public_key(&writer), 1);
    let mut journal = Journal::create(VecStore::default(), genesis).unwrap();
    let mut scratch = [0u8; 1024];
    let mut out = [0u8; 1024];

    let mut written = 0;
    while written < entries {
        let mut intents = Vec::new();
        for index in 0..block {
            let mut key = [0u8; 16];
            key[..8].copy_from_slice(&((written + index) as u64).to_be_bytes());
            let key = IdempotencyKey(key);
            let body = Body::ActionIntent {
                key,
                class: EffectClass::Idempotent,
                call: CONTENT,
            };
            let appended = journal
                .append(&writer, Timestamp(0), body, &mut scratch, &mut out)
                .unwrap();
            intents.push((key, appended));
        }
        for (key, intent) in intents {
            let body = Body::ActionResult {
                key,
                intent: intent.seq,
                intent_digest: intent.digest,
                result: CONTENT,
            };
            journal
                .append(&writer, Timestamp(0), body, &mut scratch, &mut out)
                .unwrap();
        }
        written += 2 * block;
    }

    let store = journal.into_store();
    let mut buffer = vec![0u8; MAX_ENTRY_LEN];
    let start = Instant::now();
    verify(&store, genesis, None, &mut buffer).unwrap();
    start.elapsed().as_secs_f64()
}

#[test]
#[ignore = "a measurement; run it in release mode"]
fn verification_time_by_journal_length() {
    for blocks in [4, 8, 16, 64] {
        let entries = blocks * 2 * MAX_OPEN_INTENTS;
        let seconds = measure(entries, MAX_OPEN_INTENTS);
        println!(
            "{entries} entries, {MAX_OPEN_INTENTS} intents open at once: {seconds:.3} s, {:.1} us per entry",
            seconds * 1e6 / entries as f64
        );
    }
}
