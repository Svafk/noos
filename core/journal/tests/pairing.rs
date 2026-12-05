//! Intents and results: a result answers an intent with the same key, and
//! an intent is answered at most once. The writer refuses to append a
//! result that breaks this, and a reader rejects a journal that contains
//! one, even if every entry in it is validly signed and linked.

use std::cell::Cell;

use ed25519_dalek::SigningKey;
use pas_journal::chain::{self, MAX_ENTRY_LEN, Position};
use pas_journal::entry::{Body, Entry, Header};
use pas_journal::envelope::Signer;
use pas_journal::journal::{Appended, Error, Journal, verify};
use pas_journal::store::{Index, Store};
use pas_model::{AgentId, Digest, EffectClass, IdempotencyKey, Timestamp};

const AGENT: AgentId = AgentId([0xa9; 32]);
const CONTENT: &[u8] = &[0xa1, 0x00, 0x65, b'h', b'e', b'l', b'l', b'o'];
const KEY_A: IdempotencyKey = IdempotencyKey([0x1a; 16]);
const KEY_B: IdempotencyKey = IdempotencyKey([0x1b; 16]);
const AT: Timestamp = Timestamp(1_800_000_000_000);

#[derive(Default, Clone)]
struct VecStore(Vec<Vec<u8>>);

#[derive(Debug, PartialEq, Eq)]
struct NotNext;

impl Store for VecStore {
    type Error = NotNext;

    fn len(&self) -> Result<u64, NotNext> {
        Ok(self.0.len() as u64)
    }

    fn read<'b>(&self, seq: u64, buffer: &'b mut [u8]) -> Result<Option<&'b [u8]>, NotNext> {
        Ok(self.0.get(seq as usize).map(|entry| {
            buffer[..entry.len()].copy_from_slice(entry);
            &buffer[..entry.len()]
        }))
    }

    fn append(&mut self, seq: u64, bytes: &[u8], _: &Index) -> Result<(), NotNext> {
        if seq != self.0.len() as u64 {
            return Err(NotNext);
        }
        self.0.push(bytes.to_vec());
        Ok(())
    }
}

fn writer() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn genesis() -> Position {
    Position::genesis(AGENT, Signer::public_key(&writer()), 1)
}

fn append<S: Store>(journal: &mut Journal<S>, body: Body<'_>) -> Result<Appended, Error<S::Error>> {
    let mut scratch = [0u8; 1024];
    let mut out = [0u8; 1024];
    journal.append(&writer(), AT, body, &mut scratch, &mut out)
}

fn intent(key: IdempotencyKey) -> Body<'static> {
    Body::ActionIntent {
        key,
        class: EffectClass::Idempotent,
        call: CONTENT,
    }
}

fn result(key: IdempotencyKey, intent: &Appended) -> Body<'static> {
    Body::ActionResult {
        key,
        intent: intent.seq,
        intent_digest: intent.digest,
        result: CONTENT,
    }
}

fn check<S: Store>(store: &S) -> Result<Position, Error<S::Error>> {
    let mut buffer = vec![0u8; MAX_ENTRY_LEN];
    verify(store, genesis(), None, &mut buffer)
}

/// Signs and stores an entry at the end of a journal without any of the
/// writer's checks, as a faulty or hostile writer would.
fn force(store: &mut VecStore, body: Body<'_>) {
    let position = check(store).unwrap_or_else(|_| last_good_position(store));
    let entry = Entry {
        header: Header {
            journal: AGENT,
            seq: position.seq,
            prev: position.prev,
            epoch: position.epoch,
            at: AT,
        },
        body,
    };
    let mut scratch = [0u8; 1024];
    let mut out = [0u8; 1024];
    let length = entry.seal(&writer(), &mut scratch, &mut out).unwrap();
    store.0.push(out[..length].to_vec());
}

/// The position after all entries, by the chain rules alone.
fn last_good_position(store: &VecStore) -> Position {
    let mut position = genesis();
    for bytes in &store.0 {
        position.accept(bytes).unwrap();
    }
    position
}

#[test]
fn results_that_answer_their_intents_are_accepted() {
    let mut journal = Journal::create(VecStore::default(), genesis()).unwrap();
    // Two intents open at once, answered in the other order, with other
    // entries between them.
    let a = append(&mut journal, intent(KEY_A)).unwrap();
    let b = append(&mut journal, intent(KEY_B)).unwrap();
    append(&mut journal, Body::Message(CONTENT)).unwrap();
    append(&mut journal, result(KEY_B, &b)).unwrap();
    append(&mut journal, Body::MemoryFact(CONTENT)).unwrap();
    append(&mut journal, result(KEY_A, &a)).unwrap();
    // A retry of the same effect is a new intent with the same key, and has
    // its own result.
    let retry = append(&mut journal, intent(KEY_A)).unwrap();
    append(&mut journal, result(KEY_A, &retry)).unwrap();

    let position = *journal.position();
    assert_eq!(check(&journal.into_store()), Ok(position));
}

#[test]
fn the_writer_refuses_a_result_that_answers_no_intent() {
    let mut journal = Journal::create(VecStore::default(), genesis()).unwrap();
    let message = append(&mut journal, Body::Message(CONTENT)).unwrap();
    let a = append(&mut journal, intent(KEY_A)).unwrap();
    let before = *journal.position();

    // The entry named is not an intent.
    assert_eq!(
        append(&mut journal, result(KEY_A, &message)),
        Err(Error::UnmatchedResult { seq: 2 })
    );
    // The intent has another key.
    assert_eq!(
        append(&mut journal, result(KEY_B, &a)),
        Err(Error::UnmatchedResult { seq: 2 })
    );
    // The hash is not that of the entry named.
    let wrong_hash = Appended {
        digest: message.digest,
        ..a
    };
    assert_eq!(
        append(&mut journal, result(KEY_A, &wrong_hash)),
        Err(Error::UnmatchedResult { seq: 2 })
    );
    // The sequence number is not that of the entry with this hash.
    let wrong_seq = Appended { seq: 0, ..a };
    assert_eq!(
        append(&mut journal, result(KEY_A, &wrong_seq)),
        Err(Error::UnmatchedResult { seq: 2 })
    );

    assert_eq!(*journal.position(), before);
    assert_eq!(journal.store().0.len(), 2);
}

#[test]
fn the_writer_refuses_a_second_result_for_an_intent() {
    let mut journal = Journal::create(VecStore::default(), genesis()).unwrap();
    let a = append(&mut journal, intent(KEY_A)).unwrap();
    append(&mut journal, result(KEY_A, &a)).unwrap();
    append(&mut journal, Body::Message(CONTENT)).unwrap();
    assert_eq!(
        append(&mut journal, result(KEY_A, &a)),
        Err(Error::DuplicateResult { seq: 3, first: 1 })
    );
    assert_eq!(journal.store().0.len(), 3);
}

#[test]
fn a_reader_rejects_a_result_that_answers_no_intent() {
    let mut journal = Journal::create(VecStore::default(), genesis()).unwrap();
    let message = append(&mut journal, Body::Message(CONTENT)).unwrap();
    let a = append(&mut journal, intent(KEY_A)).unwrap();
    let store = journal.into_store();

    let bad = [
        result(KEY_A, &message),
        result(KEY_B, &a),
        result(
            KEY_A,
            &Appended {
                digest: message.digest,
                ..a
            },
        ),
        result(KEY_A, &Appended { seq: 0, ..a }),
        result(
            KEY_A,
            &Appended {
                digest: Digest([0x33; 32]),
                ..a
            },
        ),
    ];
    for body in bad {
        let mut forged = store.clone();
        force(&mut forged, body);
        // Signed by the writer and correctly linked: the chain rules alone
        // accept it.
        assert_eq!(last_good_position(&forged).seq, 3);
        assert_eq!(check(&forged), Err(Error::UnmatchedResult { seq: 2 }));
    }
}

#[test]
fn a_reader_rejects_a_second_result_for_an_intent() {
    let mut journal = Journal::create(VecStore::default(), genesis()).unwrap();
    let a = append(&mut journal, intent(KEY_A)).unwrap();
    append(&mut journal, result(KEY_A, &a)).unwrap();
    append(&mut journal, Body::Message(CONTENT)).unwrap();
    let mut store = journal.into_store();
    force(&mut store, result(KEY_A, &a));

    assert_eq!(last_good_position(&store).seq, 4);
    assert_eq!(
        check(&store),
        Err(Error::DuplicateResult { seq: 3, first: 1 })
    );
}

/// A store that shows the journal as it is on the first read of each entry
/// and hides the first result behind a harmless entry on later reads. The
/// walk from the intent to the second result then no longer arrives at the
/// verified chain.
#[test]
fn a_store_cannot_hide_an_earlier_result() {
    struct Hiding {
        store: VecStore,
        replacement: Vec<u8>,
        reads_of_first_result: Cell<u32>,
    }
    impl Store for Hiding {
        type Error = NotNext;
        fn len(&self) -> Result<u64, NotNext> {
            self.store.len()
        }
        fn read<'b>(&self, seq: u64, buffer: &'b mut [u8]) -> Result<Option<&'b [u8]>, NotNext> {
            if seq == 1 {
                let reads = self.reads_of_first_result.get();
                self.reads_of_first_result.set(reads + 1);
                if reads > 0 {
                    let length = self.replacement.len();
                    buffer[..length].copy_from_slice(&self.replacement);
                    return Ok(Some(&buffer[..length]));
                }
            }
            self.store.read(seq, buffer)
        }
        fn append(&mut self, seq: u64, bytes: &[u8], index: &Index) -> Result<(), NotNext> {
            self.store.append(seq, bytes, index)
        }
    }

    let mut journal = Journal::create(VecStore::default(), genesis()).unwrap();
    let a = append(&mut journal, intent(KEY_A)).unwrap();
    append(&mut journal, result(KEY_A, &a)).unwrap();
    append(&mut journal, Body::Message(CONTENT)).unwrap();
    let mut store = journal.into_store();
    force(&mut store, result(KEY_A, &a));

    // A validly signed message for position 1, linked to the intent.
    let replacement = Entry {
        header: Header {
            journal: AGENT,
            seq: 1,
            prev: a.digest,
            epoch: 1,
            at: AT,
        },
        body: Body::Message(CONTENT),
    };
    let mut scratch = [0u8; 1024];
    let mut out = [0u8; 1024];
    let length = replacement.seal(&writer(), &mut scratch, &mut out).unwrap();

    let hiding = Hiding {
        store,
        replacement: out[..length].to_vec(),
        reads_of_first_result: Cell::new(0),
    };
    assert_eq!(
        check(&hiding),
        Err(Error::Chain {
            seq: 2,
            error: chain::Error::BrokenLink
        })
    );
    assert!(hiding.reads_of_first_result.get() >= 2);
}
