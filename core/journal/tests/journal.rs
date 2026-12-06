//! The journal as a whole: appending with one writer, verifying a stored
//! log, and rejecting a log that was modified, cut or reordered.

use ed25519_dalek::SigningKey;
use pas_journal::certificate::{Certificate, Reason};
use pas_journal::chain::{self, MAX_ENTRY_LEN, Position};
use pas_journal::entry::{self, Body, Entry, Header, Kind};
use pas_journal::envelope::{self, Signer};
use pas_journal::journal::{Error, Journal, verify};
use pas_journal::store::{Index, MemoryError, MemoryStore, Store};
use pas_model::{AgentId, Digest, EffectClass, IdempotencyKey, Timestamp};

const AGENT: AgentId = AgentId([0xa9; 32]);
const CONTENT: &[u8] = &[0xa1, 0x00, 0x65, b'h', b'e', b'l', b'l', b'o'];
const KEY: IdempotencyKey = IdempotencyKey([0x1d; 16]);
const AT: Timestamp = Timestamp(1_800_000_000_000);

/// A store whose contents a test can tamper with.
#[derive(Default, Clone)]
struct VecStore {
    entries: Vec<Vec<u8>>,
    indexes: Vec<Index>,
}

#[derive(Debug, PartialEq, Eq)]
struct NotNext;

impl Store for VecStore {
    type Error = NotNext;

    fn len(&self) -> Result<u64, NotNext> {
        Ok(self.entries.len() as u64)
    }

    fn read<'b>(&self, seq: u64, buffer: &'b mut [u8]) -> Result<Option<&'b [u8]>, NotNext> {
        Ok(self.entries.get(seq as usize).map(|entry| {
            buffer[..entry.len()].copy_from_slice(entry);
            &buffer[..entry.len()]
        }))
    }

    fn append(&mut self, seq: u64, bytes: &[u8], index: &Index) -> Result<(), NotNext> {
        if seq != self.entries.len() as u64 {
            return Err(NotNext);
        }
        self.entries.push(bytes.to_vec());
        self.indexes.push(*index);
        Ok(())
    }
}

fn writer() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn next_writer() -> SigningKey {
    SigningKey::from_bytes(&[8u8; 32])
}

fn genesis() -> Position {
    Position::genesis(AGENT, Signer::public_key(&writer()), 1)
}

fn append<S: Store>(
    journal: &mut Journal<S>,
    signer: &SigningKey,
    body: Body<'_>,
) -> Result<pas_journal::journal::Appended, Error<S::Error>> {
    let mut scratch = [0u8; 1024];
    let mut out = [0u8; 1024];
    journal.append(signer, AT, body, &mut scratch, &mut out)
}

/// Stands in for the hash of an intent until [`answering`] fills it in.
const PLACEHOLDER: Digest = Digest([0; 32]);

/// Fills in the hash of the intent that a result answers.
fn answering<'a>(body: Body<'a>, digests: &[Digest]) -> Body<'a> {
    match body {
        Body::ActionResult {
            key,
            intent,
            result,
            ..
        } => Body::ActionResult {
            key,
            intent,
            intent_digest: digests[intent as usize],
            result,
        },
        other => other,
    }
}

/// A journal of six entries: a schema declaration, a message, an intent,
/// its result, a memory fact and a checkpoint.
fn sample() -> (VecStore, Position) {
    let mut journal = Journal::create(VecStore::default(), genesis()).unwrap();
    let writer = writer();
    let bodies = [
        Body::SchemaDeclaration { model: 1 },
        Body::Message(CONTENT),
        Body::ActionIntent {
            key: KEY,
            class: EffectClass::Idempotent,
            call: CONTENT,
        },
        Body::ActionResult {
            key: KEY,
            intent: 2,
            intent_digest: PLACEHOLDER,
            result: CONTENT,
        },
        Body::MemoryFact(CONTENT),
        Body::Checkpoint {
            state: Digest([0x5a; 32]),
        },
    ];
    let mut digests = Vec::new();
    for (seq, body) in bodies.into_iter().enumerate() {
        let appended = append(&mut journal, &writer, answering(body, &digests)).unwrap();
        assert_eq!(appended.seq, seq as u64);
        digests.push(appended.digest);
    }
    let position = *journal.position();
    (journal.into_store(), position)
}

fn check(store: &VecStore, known: Option<&Position>) -> Result<Position, Error<NotNext>> {
    let mut buffer = vec![0u8; MAX_ENTRY_LEN];
    verify(store, genesis(), known, &mut buffer)
}

#[test]
fn an_appended_journal_verifies() {
    let (store, position) = sample();
    assert_eq!(position.seq, 6);
    assert_eq!(check(&store, None), Ok(position));
    assert_eq!(check(&store, Some(&position)), Ok(position));

    // Each entry links to the one before it.
    let mut prev = entry::GENESIS_PREV;
    for (seq, bytes) in store.entries.iter().enumerate() {
        let sealed = Entry::open(bytes, &Signer::public_key(&writer())).unwrap();
        assert_eq!(sealed.entry.header.seq, seq as u64);
        assert_eq!(sealed.entry.header.prev, prev);
        assert_eq!(sealed.entry.header.journal, AGENT);
        assert_eq!(sealed.entry.header.epoch, 1);
        prev = sealed.digest;
    }
    assert_eq!(position.prev, prev);
}

#[test]
fn storage_receives_the_derived_index() {
    let (store, _) = sample();
    let kinds: Vec<Kind> = store.indexes.iter().map(|index| index.kind).collect();
    assert_eq!(
        kinds,
        [
            Kind::SchemaDeclaration,
            Kind::Message,
            Kind::ActionIntent,
            Kind::ActionResult,
            Kind::MemoryFact,
            Kind::Checkpoint
        ]
    );
    for (index, bytes) in store.indexes.iter().zip(&store.entries) {
        assert_eq!(index.digest, Digest(envelope::digest(bytes)));
        assert_eq!(index.epoch, 1);
        let keyed = matches!(index.kind, Kind::ActionIntent | Kind::ActionResult);
        assert_eq!(index.key, keyed.then_some(KEY));
    }
}

#[test]
fn an_empty_journal_verifies() {
    assert_eq!(check(&VecStore::default(), None), Ok(genesis()));
}

/// Modified: any single bit changed in any entry.
#[test]
fn a_modified_log_is_rejected() {
    let (store, _) = sample();
    for seq in 0..store.entries.len() {
        for index in 0..store.entries[seq].len() {
            let mut tampered = store.clone();
            tampered.entries[seq][index] ^= 0x01;
            match check(&tampered, None) {
                Err(Error::Chain { seq: at, .. }) => assert_eq!(at, seq as u64),
                other => panic!("byte {index} of entry {seq} modified: {other:?}"),
            }
        }
    }
}

/// Modified by someone who holds another key: an entry replaced by one that
/// is valid in every respect except its signer.
#[test]
fn an_entry_signed_by_another_key_is_rejected() {
    let (mut store, _) = sample();
    let original = Entry::open(&store.entries[4], &Signer::public_key(&writer())).unwrap();
    let mut scratch = [0u8; 1024];
    let mut out = [0u8; 1024];
    let length = original
        .entry
        .seal(&next_writer(), &mut scratch, &mut out)
        .unwrap();
    store.entries[4] = out[..length].to_vec();
    assert_eq!(
        check(&store, None),
        Err(Error::Chain {
            seq: 4,
            error: chain::Error::Entry(entry::Error::Envelope(envelope::Error::WrongSigner))
        })
    );
}

/// Missing from the start.
#[test]
fn a_log_missing_its_first_entry_is_rejected() {
    let (mut store, _) = sample();
    store.entries.remove(0);
    assert_eq!(
        check(&store, None),
        Err(Error::Chain {
            seq: 0,
            error: chain::Error::OutOfSequence {
                expected: 0,
                found: 1
            }
        })
    );
}

/// Missing from the middle.
#[test]
fn a_log_missing_a_middle_entry_is_rejected() {
    for removed in 1..5 {
        let (mut store, _) = sample();
        store.entries.remove(removed);
        assert_eq!(
            check(&store, None),
            Err(Error::Chain {
                seq: removed as u64,
                error: chain::Error::OutOfSequence {
                    expected: removed as u64,
                    found: removed as u64 + 1
                }
            })
        );
    }
}

/// Missing from the end. What remains is a valid shorter journal, so the
/// cut is detected only against a position known from elsewhere.
#[test]
fn a_log_missing_its_last_entries_is_rejected_against_a_known_position() {
    let (store, position) = sample();
    for kept in 0..6 {
        let mut cut = store.clone();
        cut.entries.truncate(kept);
        assert!(check(&cut, None).is_ok(), "a prefix is a valid journal");
        assert_eq!(
            check(&cut, Some(&position)),
            Err(Error::Truncated {
                known: 6,
                found: kept as u64
            })
        );
    }
}

/// A known position that is older than the journal is passed through.
#[test]
fn a_journal_that_grew_past_a_known_position_is_accepted() {
    let (store, position) = sample();
    let mut earlier = store.clone();
    earlier.entries.truncate(3);
    let known = check(&earlier, None).unwrap();
    assert_eq!(known.seq, 3);
    assert_eq!(check(&store, Some(&known)), Ok(position));
}

/// Rolled back and continued differently: the log is as long as before, or
/// longer, and every entry is validly signed, but it no longer passes
/// through the known position.
#[test]
fn a_rewritten_log_is_rejected_against_a_known_position() {
    let (store, position) = sample();

    let mut rolled_back = store.clone();
    rolled_back.entries.truncate(4);
    let mut buffer = vec![0u8; MAX_ENTRY_LEN];
    let mut journal = Journal::open(rolled_back, genesis(), None, &mut buffer).unwrap();
    for _ in 0..3 {
        append(&mut journal, &writer(), Body::Message(CONTENT)).unwrap();
    }
    let rewritten = journal.into_store();

    assert!(check(&rewritten, None).is_ok());
    assert_eq!(
        check(&rewritten, Some(&position)),
        Err(Error::Diverged { seq: 6 })
    );
}

/// Reordered: any two entries swapped.
#[test]
fn a_reordered_log_is_rejected() {
    let (store, _) = sample();
    for first in 0..6 {
        for second in first + 1..6 {
            let mut reordered = store.clone();
            reordered.entries.swap(first, second);
            assert_eq!(
                check(&reordered, None),
                Err(Error::Chain {
                    seq: first as u64,
                    error: chain::Error::OutOfSequence {
                        expected: first as u64,
                        found: second as u64
                    }
                })
            );
        }
    }
}

/// Repeated: an entry stored twice.
#[test]
fn a_log_with_a_repeated_entry_is_rejected() {
    let (mut store, _) = sample();
    let copy = store.entries[2].clone();
    store.entries.insert(3, copy);
    assert_eq!(
        check(&store, None),
        Err(Error::Chain {
            seq: 3,
            error: chain::Error::OutOfSequence {
                expected: 3,
                found: 2
            }
        })
    );
}

/// An entry with the right sequence number that does not link to its
/// predecessor: taken from another history of the same journal.
#[test]
fn an_entry_from_another_history_is_rejected() {
    let (mut store, _) = sample();

    // Another history that differs from entry 1 on.
    let mut other = Journal::create(VecStore::default(), genesis()).unwrap();
    append(&mut other, &writer(), Body::SchemaDeclaration { model: 2 }).unwrap();
    append(&mut other, &writer(), Body::Message(CONTENT)).unwrap();
    append(&mut other, &writer(), Body::Message(CONTENT)).unwrap();
    let other = other.into_store();

    store.entries[2] = other.entries[2].clone();
    assert_eq!(
        check(&store, None),
        Err(Error::Chain {
            seq: 2,
            error: chain::Error::BrokenLink
        })
    );
}

#[test]
fn an_entry_of_another_journal_is_rejected() {
    let other_agent = Position::genesis(AgentId([0xbb; 32]), Signer::public_key(&writer()), 1);
    let mut other = Journal::create(VecStore::default(), other_agent).unwrap();
    append(&mut other, &writer(), Body::SchemaDeclaration { model: 1 }).unwrap();
    assert_eq!(
        check(&other.into_store(), None),
        Err(Error::Chain {
            seq: 0,
            error: chain::Error::WrongJournal
        })
    );
}

/// An entry that claims another epoch than the current one, signed by the
/// current writer, does not continue the journal.
#[test]
fn an_entry_of_another_epoch_is_rejected() {
    let (mut store, position) = sample();
    for epoch in [0, 2] {
        let entry = Entry {
            header: Header {
                journal: AGENT,
                seq: position.seq,
                prev: position.prev,
                epoch,
                at: AT,
            },
            body: Body::Message(CONTENT),
        };
        let mut scratch = [0u8; 1024];
        let mut out = [0u8; 1024];
        let length = entry.seal(&writer(), &mut scratch, &mut out).unwrap();
        store.entries.truncate(6);
        store.entries.push(out[..length].to_vec());
        assert_eq!(
            check(&store, None),
            Err(Error::Chain {
                seq: 6,
                error: chain::Error::WrongEpoch {
                    expected: 1,
                    found: epoch
                }
            })
        );
    }
}

#[test]
fn a_store_that_withholds_an_entry_is_rejected() {
    /// Reports one entry more than it returns.
    struct Lying(VecStore);
    impl Store for Lying {
        type Error = NotNext;
        fn len(&self) -> Result<u64, NotNext> {
            Ok(self.0.len()? + 1)
        }
        fn read<'b>(&self, seq: u64, buffer: &'b mut [u8]) -> Result<Option<&'b [u8]>, NotNext> {
            self.0.read(seq, buffer)
        }
        fn append(&mut self, seq: u64, bytes: &[u8], index: &Index) -> Result<(), NotNext> {
            self.0.append(seq, bytes, index)
        }
    }
    let (store, _) = sample();
    let mut buffer = vec![0u8; MAX_ENTRY_LEN];
    assert_eq!(
        verify(&Lying(store), genesis(), None, &mut buffer),
        Err(Error::MissingEntry { seq: 6 })
    );
}

#[test]
fn only_the_current_writer_appends() {
    let (store, _) = sample();
    let mut buffer = vec![0u8; MAX_ENTRY_LEN];
    let mut journal = Journal::open(store, genesis(), None, &mut buffer).unwrap();
    let before = *journal.position();
    assert_eq!(
        append(&mut journal, &next_writer(), Body::Message(CONTENT)),
        Err(Error::NotWriter)
    );
    assert_eq!(*journal.position(), before);
    assert_eq!(journal.store().entries.len(), 6);
}

/// A lease transfer hands the journal to the next writer in a later epoch.
/// From then on the previous writer can neither append nor have its entries
/// accepted by a reader.
#[test]
fn a_lease_transfer_changes_the_writer() {
    let (store, _) = sample();
    let mut buffer = vec![0u8; MAX_ENTRY_LEN];
    let mut journal = Journal::open(store, genesis(), None, &mut buffer).unwrap();
    let next = next_writer();

    append(
        &mut journal,
        &writer(),
        Body::LeaseTransfer {
            to: Signer::public_key(&next),
            epoch: 5,
        },
    )
    .unwrap();
    assert_eq!(journal.position().writer, Signer::public_key(&next));
    assert_eq!(journal.position().epoch, 5);

    assert_eq!(
        append(&mut journal, &writer(), Body::Message(CONTENT)),
        Err(Error::NotWriter)
    );
    let handed_over = *journal.position();

    // The previous writer forges entry 7 on its own, in its old epoch and
    // in the new one. A reader rejects both.
    for epoch in [1, 5] {
        let forged = Entry {
            header: Header {
                journal: AGENT,
                seq: handed_over.seq,
                prev: handed_over.prev,
                epoch,
                at: AT,
            },
            body: Body::Message(CONTENT),
        };
        let mut scratch = [0u8; 1024];
        let mut out = [0u8; 1024];
        let length = forged.seal(&writer(), &mut scratch, &mut out).unwrap();
        let mut store = journal.store().clone();
        store.entries.push(out[..length].to_vec());
        assert_eq!(
            check(&store, None),
            Err(Error::Chain {
                seq: 7,
                error: chain::Error::Entry(entry::Error::Envelope(envelope::Error::WrongSigner))
            })
        );
    }

    // The next writer continues, and the whole journal verifies from the
    // original genesis.
    let appended = append(&mut journal, &next, Body::Message(CONTENT)).unwrap();
    assert_eq!(appended.seq, 7);
    let position = *journal.position();
    let store = journal.into_store();
    assert_eq!(check(&store, Some(&handed_over)), Ok(position));
    assert_eq!(store.indexes[7].epoch, 5);
}

#[test]
fn an_invalid_entry_is_not_appended() {
    let (store, _) = sample();
    let mut buffer = vec![0u8; MAX_ENTRY_LEN];
    let mut journal = Journal::open(store, genesis(), None, &mut buffer).unwrap();
    let before = *journal.position();

    // A result that does not follow its intent.
    assert_eq!(
        append(
            &mut journal,
            &writer(),
            Body::ActionResult {
                key: KEY,
                intent: 6,
                intent_digest: PLACEHOLDER,
                result: CONTENT
            }
        ),
        Err(Error::Chain {
            seq: 6,
            error: chain::Error::Entry(entry::Error::ResultBeforeIntent)
        })
    );
    // Content that is not deterministic CBOR.
    assert!(matches!(
        append(&mut journal, &writer(), Body::Message(&[0xa2, 1, 0, 0, 0])),
        Err(Error::Chain {
            seq: 6,
            error: chain::Error::Entry(entry::Error::Content(_))
        })
    ));
    assert_eq!(*journal.position(), before);
    assert_eq!(journal.store().entries.len(), 6);
}

#[test]
fn an_entry_over_the_size_limit_is_not_appended_or_accepted() {
    // A byte string that makes the signed entry larger than the limit.
    let mut content = vec![0x5a, 0x00, 0x01, 0x00, 0x00];
    content.extend(std::iter::repeat_n(0u8, 65_536));

    let mut journal = Journal::create(VecStore::default(), genesis()).unwrap();
    let mut scratch = vec![0u8; 2 * MAX_ENTRY_LEN];
    let mut out = vec![0u8; 2 * MAX_ENTRY_LEN];
    assert_eq!(
        journal.append(
            &writer(),
            AT,
            Body::Message(&content),
            &mut scratch,
            &mut out
        ),
        Err(Error::Chain {
            seq: 0,
            error: chain::Error::TooLarge
        })
    );
    assert_eq!(journal.store().entries.len(), 0);

    // With small buffers the caller is told the buffers are the problem.
    let mut small = [0u8; 64];
    assert_eq!(
        journal.append(&writer(), AT, Body::Message(CONTENT), &mut small, &mut out),
        Err(Error::BufferFull)
    );

    // A reader rejects such an entry even if it is correctly signed.
    let entry = Entry {
        header: Header {
            journal: AGENT,
            seq: 0,
            prev: entry::GENESIS_PREV,
            epoch: 1,
            at: AT,
        },
        body: Body::Message(&content),
    };
    let length = entry.seal(&writer(), &mut scratch, &mut out).unwrap();
    assert!(length > MAX_ENTRY_LEN);
    assert_eq!(
        genesis().accept(&out[..length]),
        Err(chain::Error::TooLarge)
    );
}

#[test]
fn a_journal_is_created_only_in_an_empty_store_from_a_genesis_position() {
    let (store, position) = sample();
    assert!(matches!(
        Journal::create(store.clone(), genesis()),
        Err(Error::NotEmpty)
    ));
    assert!(matches!(
        Journal::create(VecStore::default(), position),
        Err(Error::NotGenesis)
    ));
    let mut buffer = vec![0u8; MAX_ENTRY_LEN];
    assert_eq!(
        verify(&store, position, None, &mut buffer),
        Err(Error::NotGenesis)
    );
}

#[test]
fn a_failing_store_leaves_the_journal_unchanged() {
    let mut store: MemoryStore<400, 8> = MemoryStore::new();
    let mut journal = Journal::create(&mut store, genesis()).unwrap();
    append(
        &mut journal,
        &writer(),
        Body::SchemaDeclaration { model: 1 },
    )
    .unwrap();
    let before = *journal.position();
    // The second entry does not fit in what is left of 400 bytes.
    let mut result = Ok(());
    for _ in 0..4 {
        if let Err(error) = append(&mut journal, &writer(), Body::Message(CONTENT)) {
            result = Err((error, *journal.position()));
            break;
        }
    }
    let (error, after) = result.unwrap_err();
    assert_eq!(error, Error::Store(MemoryError::Full));
    assert!(after.seq >= before.seq);
    assert_eq!(after.seq, store.len().unwrap());
}

#[test]
fn the_memory_store_is_append_only() {
    let mut store: MemoryStore<4096, 4> = MemoryStore::new();
    assert_eq!(store.is_empty(), Ok(true));
    {
        let mut journal = Journal::create(&mut store, genesis()).unwrap();
        for _ in 0..4 {
            append(&mut journal, &writer(), Body::Message(CONTENT)).unwrap();
        }
        assert_eq!(
            append(&mut journal, &writer(), Body::Message(CONTENT)),
            Err(Error::Store(MemoryError::Full))
        );
    }
    assert_eq!(store.len(), Ok(4));

    let mut buffer = vec![0u8; MAX_ENTRY_LEN];
    let position = verify(&store, genesis(), None, &mut buffer).unwrap();
    assert_eq!(position.seq, 4);

    // An entry is neither overwritten nor written past the end.
    let first = store.read(0, &mut buffer).unwrap().unwrap().to_vec();
    let index = Index {
        kind: Kind::Message,
        epoch: 1,
        key: None,
        digest: Digest(envelope::digest(&first)),
    };
    assert_eq!(store.append(0, &first, &index), Err(MemoryError::NotNext));
    assert_eq!(store.append(9, &first, &index), Err(MemoryError::NotNext));
    assert_eq!(store.read(4, &mut buffer), Ok(None));
    assert_eq!(
        store.read(0, &mut [0u8; 8]),
        Err(MemoryError::BufferTooSmall)
    );
}

fn authority() -> SigningKey {
    SigningKey::from_bytes(&[9u8; 32])
}

/// The certificate the authority issues to continue the journal at
/// `position` with `writer` in `epoch`.
fn certify(position: &Position, writer: &SigningKey, epoch: u64, reason: Reason) -> Vec<u8> {
    let certificate = Certificate {
        journal: position.journal,
        seq: position.seq,
        prev: position.prev,
        epoch,
        writer: Signer::public_key(writer),
        reason,
    };
    let mut scratch = [0u8; 256];
    let mut out = [0u8; 512];
    let length = certificate
        .seal(&authority(), &mut scratch, &mut out)
        .unwrap();
    out[..length].to_vec()
}

/// After a handover that the destination never took up, the source
/// continues with a certificate of abort; a later takeover hands the
/// journal to another writer. A reader with the authority key accepts the
/// whole journal, one without it stops at the first certified transfer.
#[test]
fn certified_transfers_continue_the_journal_after_abort_and_takeover() {
    let genesis = genesis().with_authority(Signer::public_key(&authority()));
    let mut journal = Journal::create(VecStore::default(), genesis).unwrap();
    let source = writer();
    let destination = next_writer();
    let principal_choice = SigningKey::from_bytes(&[0x0b; 32]);

    append(&mut journal, &source, Body::Message(CONTENT)).unwrap();
    append(
        &mut journal,
        &source,
        Body::LeaseTransfer {
            to: Signer::public_key(&destination),
            epoch: 2,
        },
    )
    .unwrap();

    // Abort: the source writes again, in epoch 3, by certificate.
    let abort = certify(journal.position(), &source, 3, Reason::Abort);
    let body = Body::CertifiedTransfer {
        to: Signer::public_key(&source),
        epoch: 3,
        certificate: &abort,
    };
    // Only the certified writer can append it.
    assert_eq!(
        append(&mut journal, &destination, body),
        Err(Error::NotWriter)
    );
    let aborted = append(&mut journal, &source, body).unwrap();
    assert_eq!(journal.position().epoch, 3);
    assert_eq!(journal.position().writer, Signer::public_key(&source));
    append(&mut journal, &source, Body::Message(CONTENT)).unwrap();

    // The destination that was handed epoch 2 can no longer write.
    assert_eq!(
        append(&mut journal, &destination, Body::Message(CONTENT)),
        Err(Error::NotWriter)
    );

    // Takeover: the principal names another writer, in epoch 4.
    let takeover = certify(journal.position(), &principal_choice, 4, Reason::Takeover);
    append(
        &mut journal,
        &principal_choice,
        Body::CertifiedTransfer {
            to: Signer::public_key(&principal_choice),
            epoch: 4,
            certificate: &takeover,
        },
    )
    .unwrap();
    append(&mut journal, &principal_choice, Body::Message(CONTENT)).unwrap();
    let end = *journal.position();
    assert_eq!((end.seq, end.epoch), (6, 4));

    let store = journal.into_store();
    let mut buffer = vec![0u8; MAX_ENTRY_LEN];
    assert_eq!(verify(&store, genesis, Some(&end), &mut buffer), Ok(end));
    assert_eq!(store.indexes[aborted.seq as usize].epoch, 3);
    assert_eq!(
        verify(&store, self::genesis(), None, &mut buffer),
        Err(Error::Chain {
            seq: aborted.seq,
            error: chain::Error::NoAuthority
        })
    );
}

/// A certificate attaches to one point of the journal. Once the journal has
/// moved past it, the certificate is of no use: it cannot cut off the
/// entries written after the point it names.
#[test]
fn a_certificate_does_not_attach_to_another_point() {
    let genesis = genesis().with_authority(Signer::public_key(&authority()));
    let mut journal = Journal::create(VecStore::default(), genesis).unwrap();
    let source = writer();
    let other = next_writer();
    append(&mut journal, &source, Body::Message(CONTENT)).unwrap();

    let early = certify(journal.position(), &other, 2, Reason::Takeover);
    append(&mut journal, &source, Body::Message(CONTENT)).unwrap();
    let body = Body::CertifiedTransfer {
        to: Signer::public_key(&other),
        epoch: 2,
        certificate: &early,
    };
    assert_eq!(
        append(&mut journal, &other, body),
        Err(Error::Chain {
            seq: 2,
            error: chain::Error::CertificateMismatch
        })
    );
    assert_eq!(journal.position().seq, 2);
}
