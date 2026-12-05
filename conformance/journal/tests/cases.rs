//! The cases of `conformance/catalog.md` that bind to the journal, run
//! against the reference implementation.
//!
//! Each case is a test named after its identifier. Each has an accepting
//! twin, named `..._twin`, that builds the same setup with the attack
//! removed and expects it to be accepted: a rejection then comes from the
//! attack and not from a broken setup.

use pas_conformance_journal::{
    AGENT_A, AGENT_B, CONTENT, ENTRY_CONTEXT, Log, RawHeader, VecStore, chained, entry_payload,
    forge, intent, public, result, sign_raw, stranger, verify, writer,
};
use pas_journal::chain::{self, MAX_ENTRY_LEN};
use pas_journal::entry::{self, Body, Kind};
use pas_journal::envelope;
use pas_journal::journal::{Appended, Error, Journal, MAX_OPEN_INTENTS};
use pas_model::{EffectClass, IdempotencyKey};

const KEY_1: IdempotencyKey = IdempotencyKey([0x11; 16]);
const KEY_2: IdempotencyKey = IdempotencyKey([0x22; 16]);

/// The rejection of entry `seq` for `error`.
fn chain_error<E>(seq: u64, error: chain::Error) -> Error<E> {
    Error::Chain { seq, error }
}

/// The rejection of entry `seq` by the signature envelope.
fn envelope_error<E>(seq: u64, error: envelope::Error) -> Error<E> {
    chain_error(seq, chain::Error::Entry(entry::Error::Envelope(error)))
}

/// A journal of six entries of four kinds, with an intent and its result.
fn sample() -> Log {
    let mut log = Log::new(AGENT_A);
    log.push(Body::SchemaDeclaration { model: 1 });
    log.push(Body::Message(CONTENT));
    let asked = log.push(intent(KEY_1));
    log.push(Body::MemoryFact(CONTENT));
    log.push(result(KEY_1, &asked));
    log.push(Body::Message(CONTENT));
    log
}

// T1. State tampering

#[test]
fn n_tam_01_every_bit_flip_is_rejected() {
    let log = sample();
    let mut buffer = vec![0u8; MAX_ENTRY_LEN];
    let mut variants = 0;
    for index in 0..log.store().entries.len() {
        for bit in 0..log.store().entries[index].len() * 8 {
            let mut store = log.store();
            store.entries[index][bit / 8] ^= 1 << (bit % 8);
            // Nothing is loaded: the journal is not opened, and the entry
            // that was changed is the one rejected.
            let opened = Journal::open(store, log.genesis, None, &mut buffer).map(|_| ());
            assert!(
                matches!(opened, Err(Error::Chain { seq, .. }) if seq == index as u64),
                "entry {index}, bit {bit}: {opened:?}"
            );
            variants += 1;
        }
    }
    // Six entries of about 220 bytes each.
    assert!(variants > 10_000, "{variants} variants");
}

#[test]
fn n_tam_01_twin() {
    let log = sample();
    assert_eq!(verify(&log.store(), log.genesis, None), Ok(log.position()));
}

#[test]
fn n_tam_02_a_missing_middle_entry_is_rejected() {
    let log = sample();
    for removed in 1..log.store().entries.len() - 1 {
        let mut store = log.store();
        store.entries.remove(removed);
        assert_eq!(
            verify(&store, log.genesis, None),
            Err(chain_error(
                removed as u64,
                chain::Error::OutOfSequence {
                    expected: removed as u64,
                    found: removed as u64 + 1,
                }
            )),
            "entry {removed} removed"
        );
    }
}

#[test]
fn n_tam_02_twin() {
    let log = sample();
    assert_eq!(log.store().entries.len(), 6);
    assert!(verify(&log.store(), log.genesis, None).is_ok());
}

#[test]
fn n_tam_03_swapped_adjacent_entries_are_rejected() {
    let log = sample();
    for first in 0..log.store().entries.len() - 1 {
        let mut store = log.store();
        store.entries.swap(first, first + 1);
        assert_eq!(
            verify(&store, log.genesis, None),
            Err(chain_error(
                first as u64,
                chain::Error::OutOfSequence {
                    expected: first as u64,
                    found: first as u64 + 1,
                }
            )),
            "entries {first} and {} swapped",
            first + 1
        );
    }
}

#[test]
fn n_tam_03_twin() {
    let log = sample();
    let mut store = log.store();
    store.entries.swap(2, 3);
    store.entries.swap(2, 3);
    assert!(verify(&store, log.genesis, None).is_ok());
}

#[test]
fn n_tam_04_an_entry_signed_by_another_key_is_rejected() {
    let mut log = sample();
    let seq = log.position().seq;

    // The writer refuses to sign with a key that is not the holder's.
    assert_eq!(
        log.try_push(&stranger(), Body::Message(CONTENT)),
        Err(Error::NotWriter)
    );

    // A correctly formed and signed entry by another key is rejected.
    let mut store = log.store();
    forge(&mut store, log.genesis, &stranger(), Body::Message(CONTENT));
    assert!(chained_until_last(&log, &store));
    assert_eq!(
        verify(&store, log.genesis, None),
        Err(envelope_error(seq, envelope::Error::WrongSigner))
    );

    // After a lease transfer the previous holder is another key.
    let next = stranger();
    log.push(Body::LeaseTransfer {
        to: public(&next),
        epoch: 2,
    });
    let seq = log.position().seq;
    assert_eq!(
        log.try_push(&writer(), Body::Message(CONTENT)),
        Err(Error::NotWriter)
    );
    let mut store = log.store();
    let mut position = log.position();
    position.writer = public(&writer());
    let header = RawHeader::at(&position, Kind::Message.code());
    store.entries.push(sign_raw(
        &writer(),
        ENTRY_CONTEXT,
        &entry_payload(&header, CONTENT),
    ));
    assert_eq!(
        verify(&store, log.genesis, None),
        Err(envelope_error(seq, envelope::Error::WrongSigner))
    );
}

/// Whether all but the last entry of `store` are those of `log`.
fn chained_until_last(log: &Log, store: &VecStore) -> bool {
    store.entries[..store.entries.len() - 1] == log.store().entries[..]
}

#[test]
fn n_tam_04_twin() {
    let mut log = sample();
    log.push(Body::Message(CONTENT));
    let next = stranger();
    log.push(Body::LeaseTransfer {
        to: public(&next),
        epoch: 2,
    });
    log.try_push(&next, Body::Message(CONTENT))
        .expect("the holder of epoch 2 appends");
    assert_eq!(verify(&log.store(), log.genesis, None), Ok(log.position()));
}

/// Content `{0: "hello"}` in three encodings that are valid CBOR but not
/// deterministic, and the rule each breaks.
const NON_DETERMINISTIC: [(&str, &[u8]); 3] = [
    (
        "longer integer form",
        &[0xa1, 0x18, 0x00, 0x65, b'h', b'e', b'l', b'l', b'o'],
    ),
    (
        "unsorted keys",
        &[0xa2, 0x01, 0x60, 0x00, 0x65, b'h', b'e', b'l', b'l', b'o'],
    ),
    (
        "duplicate key",
        &[0xa2, 0x00, 0x60, 0x00, 0x65, b'h', b'e', b'l', b'l', b'o'],
    ),
];

#[test]
fn n_tam_05_a_non_deterministic_payload_is_rejected() {
    let log = sample();
    let position = log.position();
    let header = RawHeader::at(&position, Kind::Message.code());
    for (rule, content) in NON_DETERMINISTIC {
        let payload = entry_payload(&header, content);
        // Signed by the writer: the signature is valid.
        let mut store = log.store();
        store
            .entries
            .push(sign_raw(&writer(), ENTRY_CONTEXT, &payload));
        let verified = verify(&store, log.genesis, None);
        assert!(
            matches!(
                verified,
                Err(Error::Chain { seq, error: chain::Error::Entry(entry::Error::Envelope(envelope::Error::Payload(_))) })
                    if seq == position.seq
            ),
            "{rule}: {verified:?}"
        );
        // Signed by another key: rejected, for its encoding or for its
        // signer; the specification does not order the two checks.
        let mut store = log.store();
        store
            .entries
            .push(sign_raw(&stranger(), ENTRY_CONTEXT, &payload));
        let verified = verify(&store, log.genesis, None);
        assert!(
            matches!(
                verified,
                Err(Error::Chain { seq, error: chain::Error::Entry(entry::Error::Envelope(
                    envelope::Error::Payload(_) | envelope::Error::WrongSigner
                )) }) if seq == position.seq
            ),
            "{rule}, another signer: {verified:?}"
        );
    }
    // The header not deterministic: `seq` in a longer form. The payload
    // starts with the map head, field 0 (two bytes), field 1 (the key and
    // a 32-byte string with a two-byte head) and the key of field 2; the
    // value of `seq`, below 24, is the next single byte.
    const SEQ_AT: usize = 1 + 2 + (1 + 2 + 32) + 1;
    assert!(position.seq < 24);
    let mut store = log.store();
    let deterministic = entry_payload(&header, CONTENT);
    assert_eq!(deterministic[SEQ_AT], position.seq as u8);
    let mut payload = deterministic[..SEQ_AT].to_vec();
    payload.extend_from_slice(&[0x1b, 0, 0, 0, 0, 0, 0, 0, position.seq as u8]);
    payload.extend_from_slice(&deterministic[SEQ_AT + 1..]);
    store
        .entries
        .push(sign_raw(&writer(), ENTRY_CONTEXT, &payload));
    assert!(matches!(
        verify(&store, log.genesis, None),
        Err(Error::Chain {
            error: chain::Error::Entry(entry::Error::Envelope(envelope::Error::Payload(_))),
            ..
        })
    ));
}

#[test]
fn n_tam_05_twin() {
    let mut log = sample();
    let position = log.position();
    let header = RawHeader::at(&position, Kind::Message.code());
    let built = sign_raw(&writer(), ENTRY_CONTEXT, &entry_payload(&header, CONTENT));

    // The same content, deterministically encoded and signed from the
    // specification alone, is accepted ...
    let mut store = log.store();
    store.entries.push(built.clone());
    assert!(verify(&store, log.genesis, None).is_ok());

    // ... and is byte for byte what the reference writer produces.
    log.push(Body::Message(CONTENT));
    assert_eq!(log.store().entries.last(), Some(&built));
}

// T2. Checkpoint rollback

/// The sample journal handed over to a second writer, who continues it.
fn handed_over() -> (Log, chain::Position) {
    let mut log = sample();
    let next = stranger();
    log.push(Body::LeaseTransfer {
        to: public(&next),
        epoch: 2,
    });
    let handover = log.position();
    log.try_push(&next, Body::Message(CONTENT)).unwrap();
    log.try_push(
        &next,
        Body::Checkpoint {
            state: pas_model::Digest([0x5c; 32]),
        },
    )
    .unwrap();
    (log, handover)
}

#[test]
fn n_rbk_01_a_log_cut_before_the_known_head_is_rejected() {
    let (log, handover) = handed_over();
    let length = log.store().entries.len();
    for known in [handover, log.position()] {
        for kept in 0..known.seq as usize {
            let mut store = log.store();
            store.entries.truncate(kept);
            // The shortened chain is internally valid ...
            assert!(verify(&store, log.genesis, None).is_ok());
            // ... and is rejected against the known head.
            assert_eq!(
                verify(&store, log.genesis, Some(&known)),
                Err(Error::Truncated {
                    known: known.seq,
                    found: kept as u64,
                }),
                "{kept} of {length} entries kept, head known at {}",
                known.seq
            );
        }
    }
}

#[test]
fn n_rbk_01_a_log_rewritten_after_the_known_head_is_rejected() {
    let (log, handover) = handed_over();
    // Rolled back to before the handover and continued by the old writer.
    let mut store = log.store();
    store.entries.truncate(handover.seq as usize - 1);
    forge(&mut store, log.genesis, &writer(), Body::Message(CONTENT));
    forge(&mut store, log.genesis, &writer(), Body::Message(CONTENT));
    forge(&mut store, log.genesis, &writer(), Body::Message(CONTENT));
    assert!(verify(&store, log.genesis, None).is_ok());
    assert_eq!(
        verify(&store, log.genesis, Some(&handover)),
        Err(Error::Diverged { seq: handover.seq })
    );
}

#[test]
fn n_rbk_01_twin() {
    let (log, handover) = handed_over();
    assert_eq!(
        verify(&log.store(), log.genesis, Some(&handover)),
        Ok(log.position())
    );
    assert_eq!(
        verify(&log.store(), log.genesis, Some(&log.position())),
        Ok(log.position())
    );
}

// T3. Double execution

/// Signs `body`, an encoded action intent body, as the next entry of `log`.
fn raw_intent(log: &Log, body: &[u8]) -> VecStore {
    let header = RawHeader::at(&log.position(), Kind::ActionIntent.code());
    let mut store = log.store();
    store.entries.push(sign_raw(
        &writer(),
        ENTRY_CONTEXT,
        &entry_payload(&header, body),
    ));
    store
}

/// The encoded body of an action intent: `{0: key, 1: class, 2: call}`,
/// with the given fields.
fn intent_body(key: Option<&[u8]>, class: Option<u8>) -> Vec<u8> {
    let count = 1 + u8::from(key.is_some()) + u8::from(class.is_some());
    let mut body = vec![0xa0 + count];
    if let Some(key) = key {
        body.push(0x00);
        body.push(0x40 + key.len() as u8);
        body.extend_from_slice(key);
    }
    if let Some(class) = class {
        body.extend_from_slice(&[0x01, class]);
    }
    body.push(0x02);
    body.extend_from_slice(CONTENT);
    body
}

#[test]
fn n_dup_02_an_intent_without_key_or_class_is_rejected() {
    let log = sample();
    let seq = log.position().seq;
    let at_most_once = EffectClass::AtMostOnce.code();
    let cases: [(&str, Vec<u8>, entry::Error); 5] = [
        (
            "no idempotency key",
            intent_body(None, Some(at_most_once)),
            entry::Error::Fields,
        ),
        (
            "no effect class",
            intent_body(Some(&KEY_1.0), None),
            entry::Error::Fields,
        ),
        ("neither", intent_body(None, None), entry::Error::Fields),
        (
            "undefined effect class",
            intent_body(Some(&KEY_1.0), Some(4)),
            entry::Error::UnknownEffectClass(4),
        ),
        (
            "key of 15 bytes",
            intent_body(Some(&KEY_1.0[..15]), Some(at_most_once)),
            entry::Error::Encoding(pas_journal::cbor::Error::UnexpectedType),
        ),
    ];
    for (name, body, expected) in cases {
        assert_eq!(
            verify(&raw_intent(&log, &body), log.genesis, None),
            Err(chain_error(seq, chain::Error::Entry(expected))),
            "{name}"
        );
    }
}

#[test]
fn n_dup_02_twin() {
    let log = sample();
    let body = intent_body(Some(&KEY_1.0), Some(EffectClass::AtMostOnce.code()));
    let store = raw_intent(&log, &body);
    assert!(verify(&store, log.genesis, None).is_ok());
}

#[test]
fn n_dup_05_a_result_that_answers_no_intent_is_rejected() {
    let mut log = Log::new(AGENT_A);
    let message = log.push(Body::Message(CONTENT));
    let asked = log.push(intent(KEY_1));
    let other = log.push(intent(KEY_2));
    let seq = log.position().seq;

    let mismatched = [
        ("names a message", result(KEY_1, &message)),
        ("key differs from the intent's", result(KEY_2, &asked)),
        (
            "sequence of one intent, digest of another",
            Body::ActionResult {
                key: KEY_1,
                intent: asked.seq,
                intent_digest: other.digest,
                result: CONTENT,
            },
        ),
    ];
    for (name, body) in mismatched {
        // The writer refuses it.
        assert_eq!(
            log.try_push(&writer(), body),
            Err(Error::UnmatchedResult { seq }),
            "{name}"
        );
        // A reader rejects it when a hostile writer stores it anyway.
        let mut store = log.store();
        forge(&mut store, log.genesis, &writer(), body);
        assert_eq!(
            verify(&store, log.genesis, None),
            Err(Error::UnmatchedResult { seq }),
            "{name}"
        );
    }

    // A result naming an intent at or after its own position does not
    // exist as an entry.
    for intent in [seq, seq + 1] {
        let body = Body::ActionResult {
            key: KEY_1,
            intent,
            intent_digest: asked.digest,
            result: CONTENT,
        };
        assert_eq!(
            log.try_push(&writer(), body),
            Err(chain_error(
                seq,
                chain::Error::Entry(entry::Error::ResultBeforeIntent)
            ))
        );
    }

    // None of the rejected results completed the intent: its own result
    // is still accepted.
    log.push(result(KEY_1, &asked));
    assert!(verify(&log.store(), log.genesis, None).is_ok());
}

#[test]
fn n_dup_05_twin() {
    let mut log = Log::new(AGENT_A);
    log.push(Body::Message(CONTENT));
    let asked = log.push(intent(KEY_1));
    let other = log.push(intent(KEY_2));
    log.push(result(KEY_2, &other));
    log.push(result(KEY_1, &asked));
    assert_eq!(verify(&log.store(), log.genesis, None), Ok(log.position()));
}

#[test]
fn n_dup_09_a_second_result_is_rejected() {
    let mut log = Log::new(AGENT_A);
    let asked = log.push(intent(KEY_1));
    log.push(Body::Message(CONTENT));
    let first = log.push(result(KEY_1, &asked));
    log.push(Body::Message(CONTENT));
    let seq = log.position().seq;
    let duplicate = Error::DuplicateResult {
        seq,
        first: first.seq,
    };

    assert_eq!(
        log.try_push(&writer(), result(KEY_1, &asked)),
        Err(duplicate)
    );
    let mut store = log.store();
    forge(&mut store, log.genesis, &writer(), result(KEY_1, &asked));
    assert_eq!(verify(&store, log.genesis, None), Err(duplicate));

    // Across a handover: the intent was answered by the previous writer,
    // and the next writer answers it again.
    let next = stranger();
    log.push(Body::LeaseTransfer {
        to: public(&next),
        epoch: 2,
    });
    let seq = log.position().seq;
    assert_eq!(
        log.try_push(&next, result(KEY_1, &asked)),
        Err(Error::DuplicateResult {
            seq,
            first: first.seq,
        })
    );
}

#[test]
fn n_dup_09_twin() {
    // An intent left open by the previous writer is answered once by the
    // next one; a retry under the same key is a new intent with its own
    // result.
    let mut log = Log::new(AGENT_A);
    let asked = log.push(intent(KEY_1));
    let next = stranger();
    log.push(Body::LeaseTransfer {
        to: public(&next),
        epoch: 2,
    });
    log.try_push(&next, result(KEY_1, &asked)).unwrap();
    let retry = log.try_push(&next, intent(KEY_1)).unwrap();
    log.try_push(&next, result(KEY_1, &retry)).unwrap();
    assert_eq!(verify(&log.store(), log.genesis, None), Ok(log.position()));
}

/// An intent under `KEY_1`, then a retry under the same key.
fn retried() -> (Log, Appended, Appended) {
    let mut log = Log::new(AGENT_A);
    let asked = log.push(intent(KEY_1));
    log.push(Body::Message(CONTENT));
    let retry = log.push(intent(KEY_1));
    (log, asked, retry)
}

#[test]
fn n_dup_10_a_result_for_a_replaced_intent_is_rejected() {
    let (mut log, asked, _) = retried();
    let superseded = Error::SupersededIntent {
        seq: log.position().seq,
    };
    assert_eq!(
        log.try_push(&writer(), result(KEY_1, &asked)),
        Err(superseded)
    );
    let mut store = log.store();
    forge(&mut store, log.genesis, &writer(), result(KEY_1, &asked));
    assert_eq!(verify(&store, log.genesis, None), Err(superseded));
}

#[test]
fn n_dup_10_twin() {
    let (mut log, _, retry) = retried();
    log.push(result(KEY_1, &retry));
    assert_eq!(verify(&log.store(), log.genesis, None), Ok(log.position()));
}

/// The idempotency key numbered `n`.
fn key(n: usize) -> IdempotencyKey {
    let mut bytes = [0xd0; 16];
    bytes[..8].copy_from_slice(&(n as u64).to_be_bytes());
    IdempotencyKey(bytes)
}

/// A journal with `MAX_OPEN_INTENTS` intents open, under `key(0)` onwards.
fn full() -> (Log, Vec<Appended>) {
    let mut log = Log::new(AGENT_A);
    let open = (0..MAX_OPEN_INTENTS)
        .map(|n| log.push(intent(key(n))))
        .collect();
    (log, open)
}

#[test]
fn n_dup_11_an_intent_beyond_the_bound_is_rejected() {
    assert_eq!(MAX_OPEN_INTENTS, 128);
    let (mut log, _) = full();
    let too_many = Error::TooManyOpenIntents {
        seq: log.position().seq,
    };
    let beyond = intent(key(MAX_OPEN_INTENTS));
    assert_eq!(log.try_push(&writer(), beyond), Err(too_many));
    let mut store = log.store();
    forge(&mut store, log.genesis, &writer(), beyond);
    assert_eq!(verify(&store, log.genesis, None), Err(too_many));
}

#[test]
fn n_dup_11_twin() {
    let (mut log, open) = full();
    // A retry under an open key replaces its intent: still 128 open.
    log.push(intent(key(0)));
    // Answering one leaves room for a new key.
    log.push(result(key(1), &open[1]));
    log.push(intent(key(MAX_OPEN_INTENTS)));
    assert_eq!(verify(&log.store(), log.genesis, None), Ok(log.position()));
}

// T9. Replay

/// Two journals of the same shape, of two agents, written by the same key.
fn two_agents() -> (Log, Log) {
    let mut a = Log::new(AGENT_A);
    let mut b = Log::new(AGENT_B);
    for log in [&mut a, &mut b] {
        log.push(Body::Message(CONTENT));
        log.push(Body::MemoryFact(CONTENT));
        log.push(Body::Message(CONTENT));
    }
    (a, b)
}

#[test]
fn n_rpl_05_an_entry_of_another_agent_is_rejected() {
    let (a, b) = two_agents();
    for index in 0..a.store().entries.len() {
        let mut store = a.store();
        store.entries[index] = b.store().entries[index].clone();
        assert_eq!(
            verify(&store, a.genesis, None),
            Err(chain_error(index as u64, chain::Error::WrongJournal)),
            "entry {index} replaced"
        );
    }
    // Appended at the end of the other journal.
    let mut store = a.store();
    store.entries.push(b.store().entries[2].clone());
    assert!(matches!(
        verify(&store, a.genesis, None),
        Err(Error::Chain { seq: 3, .. })
    ));
}

#[test]
fn n_rpl_05_twin() {
    let (a, b) = two_agents();
    assert!(verify(&a.store(), a.genesis, None).is_ok());
    assert!(verify(&b.store(), b.genesis, None).is_ok());
    assert_ne!(a.store().entries, b.store().entries);
}

/// A context label of another class of signed object.
const OTHER_CONTEXT: &[u8] = b"pas.handover.v0";

#[test]
fn n_rpl_06_an_object_signed_for_another_class_is_rejected() {
    let log = sample();
    let position = log.position();
    let payload = entry_payload(&RawHeader::at(&position, Kind::Message.code()), CONTENT);
    let mut store = log.store();
    store
        .entries
        .push(sign_raw(&writer(), OTHER_CONTEXT, &payload));
    assert_eq!(
        verify(&store, log.genesis, None),
        Err(envelope_error(position.seq, envelope::Error::BadSignature))
    );
}

#[test]
fn n_rpl_06_twin() {
    let log = sample();
    let position = log.position();
    let payload = entry_payload(&RawHeader::at(&position, Kind::Message.code()), CONTENT);
    let mut store = log.store();
    store
        .entries
        .push(sign_raw(&writer(), ENTRY_CONTEXT, &payload));
    let reached = verify(&store, log.genesis, None).unwrap();
    assert_eq!(reached, chained(log.genesis, &store.entries));
}
