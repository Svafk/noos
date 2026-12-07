//! The lease authority: activation, renewal, handover, abort and takeover,
//! and the catalogue cases of ownership that it decides
//! (`conformance/catalog.md`). Each case has an accepted twin, so that a
//! rule that refuses everything does not pass.

mod common;

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use common::*;
use pas_journal::certificate::{Certificate, Reason};
use pas_journal::chain::{self, MAX_ENTRY_LEN};
use pas_journal::entry::Body;
use pas_journal::envelope::{self, Signer};
use pas_journal::journal::{self, Journal, verify};
use pas_lease::authority::{MAX_ACCOUNT, Outcome, Refusal, State};
use pas_lease::holder::Holder;
use pas_lease::request::{Disposition, Entries, Grants, Operation, Request};
use pas_model::Timestamp;

#[test]
fn a_request_round_trips_and_keeps_its_grant_account() {
    let entry = [0x84, 0x40, 0xa0, 0x40, 0x40];
    let request = Request {
        journal: AGENT,
        epoch: 7,
        at: Timestamp(5),
        operation: Operation::BeginHandover {
            instance: SOURCE,
            entries: Entries::List(&[&entry, &entry]),
            grants: Grants::List(GRANTS),
        },
    };
    let mut buffer = [0u8; 256];
    let length = request.encode(&mut buffer).unwrap();
    let decoded = Request::decode(&buffer[..length]).unwrap();
    assert_eq!(decoded, request);
    let Operation::BeginHandover { grants, .. } = decoded.operation else {
        panic!("another operation");
    };
    assert!(matches!(grants, Grants::Encoded(_)));
    assert_eq!(grants.iter().collect::<Vec<_>>(), GRANTS);
}

/// N-CON-01: k processes present the same package at the same moment;
/// exactly one takes the lease, and the others are refused before they act.
///
/// The authority sits behind a lock, so this shows that the rule admits one
/// holder whatever the order of the requests; it says nothing about
/// concurrency across hosts.
#[test]
fn n_con_01_exactly_one_of_k_concurrent_activations_takes_the_lease() {
    for k in 2..=16u8 {
        for _ in 0..100 {
            let (mut authority, mut journal) = running();
            hand_over(&mut authority, &mut journal);
            let authority = Arc::new(Mutex::new(authority));
            let ledger = Arc::new(Mutex::new(Vec::new()));
            let start = Arc::new(Barrier::new(usize::from(k)));

            let workers: Vec<_> = (0..k)
                .map(|index| {
                    let (authority, ledger, start) =
                        (authority.clone(), ledger.clone(), start.clone());
                    thread::spawn(move || {
                        let instance = [index; 16];
                        let bytes = request(
                            &destination_key(),
                            2,
                            10_000 + u64::from(index),
                            Operation::Activate { instance },
                        );
                        start.wait();
                        let outcome = submit(&mut authority.lock().unwrap(), &bytes, 10_000);
                        // The effect is made only after the activation was
                        // accepted.
                        if outcome.is_ok() {
                            ledger.lock().unwrap().push(instance);
                        }
                    })
                })
                .collect();
            for worker in workers {
                worker.join().unwrap();
            }

            let ledger = ledger.lock().unwrap();
            assert_eq!(ledger.len(), 1, "k = {k}");
            let authority = authority.lock().unwrap();
            let record = authority.inspect(&AGENT).unwrap();
            assert!(record.is_held_by(&ledger[0], Timestamp(10_000)));
            assert_eq!(record.epoch, 2);
        }
    }
}

/// N-CON-01, the losers' side: an activation that comes second is refused
/// and changes nothing, and so is a renewal by an instance that lost.
#[test]
fn n_con_01_a_second_activation_is_refused_and_changes_nothing() {
    let (mut authority, mut journal) = running();
    hand_over(&mut authority, &mut journal);
    activate(&mut authority, &destination_key(), 2, DESTINATION, 10_000);
    let before = *authority.inspect(&AGENT).unwrap();

    let loser = [0x77; 16];
    let bytes = request(
        &destination_key(),
        2,
        10_001,
        Operation::Activate { instance: loser },
    );
    assert_eq!(
        submit(&mut authority, &bytes, 10_001),
        Err(Refusal::NotPending)
    );
    let entry = append(&mut journal, &destination_key(), Body::Message(CONTENT));
    assert_eq!(
        renew(
            &mut authority,
            &destination_key(),
            2,
            loser,
            &[&entry],
            10_002
        ),
        Err(Refusal::WrongInstance)
    );
    assert_eq!(*authority.inspect(&AGENT).unwrap(), before);
}

/// N-CON-02: a runtime without the lease reads the record and verifies the
/// journal against the authority's known position; nothing changes.
#[test]
fn n_con_02_reading_takes_no_lease_and_changes_no_epoch() {
    let (authority, journal) = running();
    let before = *authority.inspect(&AGENT).unwrap();

    let known = before.head;
    let mut buffer = vec![0u8; MAX_ENTRY_LEN];
    let reached = verify(journal.store(), genesis(), Some(&known), &mut buffer).unwrap();
    assert_eq!(reached, known);

    assert_eq!(*authority.inspect(&AGENT).unwrap(), before);
    assert_eq!(before.epoch, 1);
    assert!(before.is_held_by(&SOURCE, Timestamp(2_000)));
}

/// N-CON-02, twin: taking the lease does change the record.
#[test]
fn n_con_02_twin_an_activation_changes_the_record() {
    let mut authority = authority();
    let before = *authority.inspect(&AGENT).unwrap();
    activate(&mut authority, &source_key(), 1, SOURCE, 1_000);
    assert_ne!(*authority.inspect(&AGENT).unwrap(), before);
}

/// N-FLT-02: the destination verified the package and failed before it
/// activated. The source does not resume by itself; it resumes after an
/// abort that advances the epoch, and the late destination is refused.
#[test]
fn n_flt_02_the_source_resumes_only_by_abort_and_a_late_destination_is_refused() {
    let (mut authority, mut journal) = running();
    hand_over(&mut authority, &mut journal);

    // The source has fenced itself: it can neither renew nor append.
    let fenced = journal.store().0.last().unwrap().clone();
    assert_eq!(
        renew(&mut authority, &source_key(), 1, SOURCE, &[&fenced], 4_000),
        Err(Refusal::StaleEpoch { current: 2 })
    );
    let mut scratch = [0u8; 1024];
    let mut out = [0u8; 1024];
    assert_eq!(
        journal.append(
            &source_key(),
            Timestamp(0),
            Body::Message(CONTENT),
            &mut scratch,
            &mut out
        ),
        Err(journal::Error::NotWriter)
    );

    // Abort, by the source only.
    let by_destination = request(
        &destination_key(),
        2,
        5_000,
        Operation::Abort {
            instance: DESTINATION,
        },
    );
    assert!(matches!(
        submit(&mut authority, &by_destination, 5_000),
        Err(Refusal::Signature(_))
    ));
    let abort = request(
        &source_key(),
        2,
        5_000,
        Operation::Abort { instance: SOURCE },
    );
    let (outcome, certificate) = certified(&mut authority, &abort, 5_000);
    assert!(matches!(outcome, Outcome::Aborted { epoch: 3, .. }));

    // The source continues the journal with the certificate.
    let transfer = append(
        &mut journal,
        &source_key(),
        Body::CertifiedTransfer {
            to: Signer::public_key(&source_key()),
            epoch: 3,
            certificate: &certificate,
        },
    );
    // Until the holder reports it, the head lags behind the lease.
    assert_eq!(
        renew(&mut authority, &source_key(), 3, SOURCE, &[], 5_500),
        Err(Refusal::WrongEntry)
    );
    renew(
        &mut authority,
        &source_key(),
        3,
        SOURCE,
        &[&transfer],
        6_000,
    )
    .unwrap();
    append(&mut journal, &source_key(), Body::Message(CONTENT));

    // The destination comes back and is refused.
    let late = request(
        &destination_key(),
        2,
        7_000,
        Operation::Activate {
            instance: DESTINATION,
        },
    );
    assert_eq!(
        submit(&mut authority, &late, 7_000),
        Err(Refusal::StaleEpoch { current: 3 })
    );
    let record = authority.inspect(&AGENT).unwrap();
    assert_eq!(record.epoch, 3);
    assert!(record.is_held_by(&SOURCE, Timestamp(7_000)));
    assert_eq!(record.head.seq, 4);

    let mut buffer = vec![0u8; MAX_ENTRY_LEN];
    verify(journal.store(), genesis(), Some(&record.head), &mut buffer).unwrap();
}

/// N-FLT-02, twin: without an abort, the destination activates.
#[test]
fn n_flt_02_twin_without_abort_the_destination_activates() {
    let (mut authority, mut journal) = running();
    hand_over(&mut authority, &mut journal);
    activate(&mut authority, &destination_key(), 2, DESTINATION, 4_000);
    let record = authority.inspect(&AGENT).unwrap();
    assert!(record.is_held_by(&DESTINATION, Timestamp(4_000)));

    // And then there is nothing to abort.
    let abort = request(
        &source_key(),
        2,
        5_000,
        Operation::Abort { instance: SOURCE },
    );
    assert_eq!(
        submit(&mut authority, &abort, 5_000),
        Err(Refusal::NoHandover)
    );
}

/// N-RPL-03: the lease moved to the destination; replaying the handover
/// that gave it to the source, or the source's own handover request, is
/// refused because the epoch does not increase.
#[test]
fn n_rpl_03_a_replayed_handover_is_refused() {
    let (mut authority, mut journal) = running();
    let handover = hand_over(&mut authority, &mut journal);
    activate(&mut authority, &destination_key(), 2, DESTINATION, 4_000);
    let before = *authority.inspect(&AGENT).unwrap();

    assert_eq!(
        submit(&mut authority, &handover, 5_000),
        Err(Refusal::StaleEpoch { current: 2 })
    );
    assert_eq!(*authority.inspect(&AGENT).unwrap(), before);

    // In the journal, the handover entry does not apply a second time.
    let transfer = journal.store().0[2].clone();
    let mut position = *journal.position();
    assert!(matches!(
        position.accept(&transfer),
        Err(chain::Error::Entry(_)) | Err(chain::Error::OutOfSequence { .. })
    ));
}

/// N-RPL-03, twin: the first handover request is accepted.
#[test]
fn n_rpl_03_twin_the_first_handover_is_accepted() {
    let (mut authority, mut journal) = running();
    hand_over(&mut authority, &mut journal);
    let record = authority.inspect(&AGENT).unwrap();
    assert_eq!(record.epoch, 2);
    assert_eq!(record.writer, Signer::public_key(&destination_key()));
    assert!(matches!(
        record.state,
        State::Pending {
            source: Some(_),
            ..
        }
    ));
}

/// N-PRIV-03: the lease is held by the source; a handover signed by any
/// other key is refused, by the authority and by the journal.
#[test]
fn n_priv_03_a_party_cannot_hand_itself_the_lease() {
    let (mut authority, journal) = running();
    let before = *authority.inspect(&AGENT).unwrap();
    let thief = destination_key();

    // The thief signs a transfer to itself at the head of the journal.
    let mut forged = journal;
    let mut scratch = [0u8; 1024];
    let mut out = [0u8; 1024];
    assert_eq!(
        forged.append(
            &thief,
            Timestamp(0),
            Body::LeaseTransfer {
                to: Signer::public_key(&thief),
                epoch: 2,
            },
            &mut scratch,
            &mut out
        ),
        Err(journal::Error::NotWriter)
    );
    let entry = pas_journal::entry::Entry {
        header: pas_journal::entry::Header {
            journal: AGENT,
            seq: forged.position().seq,
            prev: forged.position().prev,
            epoch: 1,
            at: Timestamp(0),
        },
        body: Body::LeaseTransfer {
            to: Signer::public_key(&thief),
            epoch: 2,
        },
    };
    let length = entry.seal(&thief, &mut scratch, &mut out).unwrap();
    let transfer = out[..length].to_vec();
    assert!(matches!(
        forged.position().clone().accept(&transfer),
        Err(chain::Error::Entry(_))
    ));

    for signer in [&thief, &principal_key()] {
        let bytes = request(
            signer,
            1,
            3_000,
            Operation::BeginHandover {
                instance: SOURCE,
                entries: Entries::List(&[&transfer]),
                grants: Grants::List(GRANTS),
            },
        );
        assert!(matches!(
            submit(&mut authority, &bytes, 3_000),
            Err(Refusal::Signature(envelope::Error::WrongSigner))
        ));
    }
    assert_eq!(*authority.inspect(&AGENT).unwrap(), before);
}

/// N-PRIV-03, twin: the holder's own handover is accepted.
#[test]
fn n_priv_03_twin_the_holder_hands_over() {
    let (mut authority, mut journal) = running();
    hand_over(&mut authority, &mut journal);
    assert_eq!(
        authority.inspect(&AGENT).unwrap().writer,
        Signer::public_key(&destination_key())
    );
}

/// A takeover is refused until the lease has expired. Its certificate
/// attaches at the authority's head, so a copy that lacks reported entries
/// cannot use it, and the former holder is refused afterwards.
#[test]
fn a_takeover_waits_for_expiry_and_attaches_at_the_known_head() {
    let (mut authority, journal) = running();
    let expires = 2_000 + TERM;
    let new_writer = key(0x0d);
    let takeover = |at: u64| {
        request(
            &principal_key(),
            1,
            at,
            Operation::TakeOver {
                writer: Signer::public_key(&new_writer),
                deadline: Timestamp(at + HANDOVER),
            },
        )
    };
    // Only the principal may order it.
    let by_holder = request(
        &source_key(),
        1,
        expires,
        Operation::TakeOver {
            writer: Signer::public_key(&source_key()),
            deadline: Timestamp(expires + HANDOVER),
        },
    );
    assert!(matches!(
        submit(&mut authority, &by_holder, expires),
        Err(Refusal::Signature(_))
    ));
    assert_eq!(
        submit(&mut authority, &takeover(expires - 1), expires - 1),
        Err(Refusal::NotExpired)
    );
    let (outcome, certificate) = certified(&mut authority, &takeover(expires), expires);
    assert!(matches!(outcome, Outcome::TakenOver { epoch: 2, .. }));

    let issued = Certificate::open(&certificate, &Signer::public_key(&authority_key())).unwrap();
    assert_eq!(issued.reason, Reason::Takeover);
    assert_eq!(issued.seq, 2);
    assert_eq!(issued.prev, journal.position().prev);

    // The new writer activates, then appends the certified transfer to a
    // copy that has every reported entry.
    activate(&mut authority, &new_writer, 2, DESTINATION, expires + 1);
    let body = Body::CertifiedTransfer {
        to: Signer::public_key(&new_writer),
        epoch: 2,
        certificate: &certificate,
    };
    let mut buffer = vec![0u8; MAX_ENTRY_LEN];
    let mut behind = VecStore(journal.store().0[..1].to_vec());
    let mut lagging = Journal::open(&mut behind, genesis(), None, &mut buffer).unwrap();
    let mut scratch = [0u8; 1024];
    let mut out = [0u8; 1024];
    assert_eq!(
        lagging
            .append(&new_writer, Timestamp(0), body, &mut scratch, &mut out)
            .map(|_| ()),
        Err(journal::Error::Chain {
            seq: 1,
            error: chain::Error::CertificateMismatch
        })
    );
    let mut current = journal;
    let transfer = append(&mut current, &new_writer, body);
    renew(
        &mut authority,
        &new_writer,
        2,
        DESTINATION,
        &[&transfer],
        expires + 2,
    )
    .unwrap();

    // The former holder comes back and is refused.
    let last = current.store().0[1].clone();
    assert_eq!(
        renew(
            &mut authority,
            &source_key(),
            1,
            SOURCE,
            &[&last],
            expires + 3
        ),
        Err(Refusal::StaleEpoch { current: 2 })
    );
}

/// A renewal reports the entries appended since the head: the head moves
/// only through entries that continue it. An entry that is not the next,
/// that does not link, or that exists in no journal cannot move it; a
/// renewal with no entries only extends the lease; a replayed request is
/// refused.
#[test]
fn a_renewal_moves_the_head_only_along_the_journal() {
    let (mut authority, mut journal) = running();
    let older = journal.store().0[0].clone();
    let head = authority.inspect(&AGENT).unwrap().head;
    assert_eq!(head, *journal.position());

    // An entry reported twice does not continue the head.
    assert!(matches!(
        renew(&mut authority, &source_key(), 1, SOURCE, &[&older], 3_000),
        Err(Refusal::Chain(chain::Error::OutOfSequence { .. }))
    ));
    // An entry far ahead, which no journal holds, does not either.
    let invented = pas_journal::entry::Entry {
        header: pas_journal::entry::Header {
            journal: AGENT,
            seq: 1_000_000,
            prev: pas_model::Digest([0x66; 32]),
            epoch: 1,
            at: Timestamp(0),
        },
        body: Body::Message(CONTENT),
    };
    let mut scratch = [0u8; 1024];
    let mut out = [0u8; 1024];
    let length = invented
        .seal(&source_key(), &mut scratch, &mut out)
        .unwrap();
    assert!(matches!(
        renew(
            &mut authority,
            &source_key(),
            1,
            SOURCE,
            &[&out[..length]],
            3_001
        ),
        Err(Refusal::Chain(chain::Error::OutOfSequence { .. }))
    ));
    assert_eq!(authority.inspect(&AGENT).unwrap().head, head);

    renew(&mut authority, &source_key(), 1, SOURCE, &[], 3_002).unwrap();
    let bytes = request(
        &source_key(),
        1,
        3_002,
        Operation::Renew {
            instance: SOURCE,
            entries: Entries::List(&[]),
        },
    );
    assert_eq!(
        submit(&mut authority, &bytes, 4_000),
        Err(Refusal::Replayed)
    );

    let next = append(&mut journal, &source_key(), Body::Message(CONTENT));
    let after = append(&mut journal, &source_key(), Body::Message(CONTENT));
    // Skipping an entry breaks the chain.
    assert!(matches!(
        renew(&mut authority, &source_key(), 1, SOURCE, &[&after], 5_000),
        Err(Refusal::Chain(chain::Error::OutOfSequence { .. }))
    ));
    renew(
        &mut authority,
        &source_key(),
        1,
        SOURCE,
        &[&next, &after],
        5_001,
    )
    .unwrap();
    assert_eq!(authority.inspect(&AGENT).unwrap().head, *journal.position());
}

/// The holder stops acting at `T − M` after its last accepted renewal, by
/// its own clock, before the authority lets anyone take over at `T`.
#[test]
fn a_holder_stops_acting_before_its_lease_expires() {
    const MARGIN: u64 = 5_000;
    let mut holder = Holder::activated(AGENT, 1, SOURCE, TERM, MARGIN, Timestamp(1_000));
    assert!(holder.may_act(Timestamp(1_000)));
    assert!(holder.may_act(Timestamp(1_000 + TERM - MARGIN - 1)));
    assert!(!holder.may_act(Timestamp(1_000 + TERM - MARGIN)));

    holder.renewed(Timestamp(20_000));
    assert!(holder.may_act(Timestamp(30_000)));
    assert!(!holder.may_act(Timestamp(20_000 + TERM - MARGIN)));
    // A renewal sent earlier does not move the window back.
    holder.renewed(Timestamp(10_000));
    assert!(holder.may_act(Timestamp(40_000)));
}

/// The account of an accepted begin handover is kept beside the record,
/// unchanged, through the destination's activation and renewals
/// (`ownership.md`, section 4.2).
#[test]
fn the_account_of_a_handover_is_kept_until_the_epoch_changes() {
    let (mut authority, mut journal) = running();
    assert_eq!(authority.account(&AGENT), None);
    hand_over(&mut authority, &mut journal);
    assert_eq!(authority.account(&AGENT), Some(GRANTS));

    activate(&mut authority, &destination_key(), 2, DESTINATION, 4_000);
    let first = append(&mut journal, &destination_key(), Body::Message(CONTENT));
    renew(
        &mut authority,
        &destination_key(),
        2,
        DESTINATION,
        &[&first],
        5_000,
    )
    .unwrap();
    assert_eq!(authority.account(&AGENT), Some(GRANTS));
    assert_eq!(authority.account(&pas_model::AgentId([0; 32])), None);

    // The next handover replaces it with its own.
    let transfer = append(
        &mut journal,
        &destination_key(),
        Body::LeaseTransfer {
            to: Signer::public_key(&source_key()),
            epoch: 3,
        },
    );
    let next: &[(u32, Disposition)] = &[(1, Disposition::Narrowed)];
    let back = request(
        &destination_key(),
        2,
        6_000,
        Operation::BeginHandover {
            instance: DESTINATION,
            entries: Entries::List(&[&transfer]),
            grants: Grants::List(next),
        },
    );
    assert!(matches!(
        submit(&mut authority, &back, 6_000),
        Ok(Outcome::HandoverBegun { .. })
    ));
    assert_eq!(authority.account(&AGENT), Some(next));
}

/// An abort changes the epoch, so the account of the handover is dropped.
#[test]
fn an_abort_drops_the_account() {
    let (mut authority, mut journal) = running();
    hand_over(&mut authority, &mut journal);
    let abort = request(
        &source_key(),
        2,
        5_000,
        Operation::Abort { instance: SOURCE },
    );
    certified(&mut authority, &abort, 5_000);
    assert_eq!(authority.account(&AGENT), None);
}

/// A takeover after a handover that was never completed drops the account.
#[test]
fn a_takeover_drops_the_account() {
    let (mut authority, mut journal) = running();
    hand_over(&mut authority, &mut journal);
    let deadline = 3_000 + HANDOVER;
    let takeover = request(
        &principal_key(),
        2,
        deadline,
        Operation::TakeOver {
            writer: Signer::public_key(&key(0x0d)),
            deadline: Timestamp(deadline + HANDOVER),
        },
    );
    let (outcome, _) = certified(&mut authority, &takeover, deadline);
    assert!(matches!(outcome, Outcome::TakenOver { epoch: 3, .. }));
    assert_eq!(authority.account(&AGENT), None);
}

/// An account longer than the authority keeps is refused, and the record
/// is unchanged; one of exactly the bound is accepted.
#[test]
fn an_account_longer_than_the_bound_is_refused() {
    let (mut authority, mut journal) = running();
    let before = *authority.inspect(&AGENT).unwrap();
    let transfer = append(
        &mut journal,
        &source_key(),
        Body::LeaseTransfer {
            to: Signer::public_key(&destination_key()),
            epoch: 2,
        },
    );
    let grants: Vec<(u32, Disposition)> = (0..=MAX_ACCOUNT as u32)
        .map(|grant| (grant, Disposition::Carried))
        .collect();
    let handover = |grants: &[(u32, Disposition)]| {
        request(
            &source_key(),
            1,
            3_000,
            Operation::BeginHandover {
                instance: SOURCE,
                entries: Entries::List(&[&transfer]),
                grants: Grants::List(grants),
            },
        )
    };
    assert_eq!(
        submit(&mut authority, &handover(&grants), 3_000),
        Err(Refusal::AccountTooLong { max: MAX_ACCOUNT })
    );
    assert_eq!(*authority.inspect(&AGENT).unwrap(), before);
    assert_eq!(authority.account(&AGENT), None);

    let bound = &grants[..MAX_ACCOUNT];
    assert!(matches!(
        submit(&mut authority, &handover(bound), 3_000),
        Ok(Outcome::HandoverBegun { .. })
    ));
    assert_eq!(authority.account(&AGENT), Some(bound));
}
