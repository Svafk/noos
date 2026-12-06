//! The rules of `pas-migration` on the procurement example: a source
//! suspends the agent and seals a package, and a destination accepts it,
//! imports its journal, reconciles and re-binds.
//!
//! Tests named after a catalogue case (`n_rpl_01_…`) implement it; the
//! accepting twin is `the_package_of_a_suspended_agent_is_accepted`.

use core::convert::Infallible;

use ed25519_dalek::SigningKey;
use enterprise_procurement::{Point, SUBMIT_KEY, journal, signed, state};
use hpke::rand_core::{TryCryptoRng, TryRng};
use pas_journal::chain::{MAX_ENTRY_LEN, Position};
use pas_journal::entry::Body;
use pas_journal::envelope::Signer;
use pas_journal::journal::{self, Journal};
use pas_journal::store::{Index, Store};
use pas_lease::request::Disposition;
use pas_migration::accept::{self, Accepted};
use pas_migration::reconcile::{self, Open};
use pas_migration::{Absent, Decision, Suspended, bound, decide, import, rebind, suspend};
use pas_model::authority::{Binding, Quantity, ToolId, Unit};
use pas_model::effect::EffectStatus;
use pas_model::memory::ArtefactRef;
use pas_model::{Digest, EffectClass, JournalSeq, State, Timestamp};
use pas_package::seal::{Contents, seal};
use pas_package::{Destination, Expect, Verified};
use sha2::{Digest as _, Sha256};

/// The requisition document the example's state names, as far as these
/// tests care.
const DOCUMENT: &[u8] = b"%PDF-1.7 requisition PR-1042 (test content)";

const AT: Timestamp = Timestamp(1_796_400_000_000);

#[derive(Debug, Default)]
struct VecStore(Vec<Vec<u8>>);

impl Store for VecStore {
    type Error = ();

    fn len(&self) -> Result<u64, ()> {
        Ok(self.0.len() as u64)
    }

    fn read<'b>(&self, seq: u64, buffer: &'b mut [u8]) -> Result<Option<&'b [u8]>, ()> {
        let Some(entry) = self.0.get(seq as usize) else {
            return Ok(None);
        };
        let target = buffer.get_mut(..entry.len()).ok_or(())?;
        target.copy_from_slice(entry);
        Ok(Some(target))
    }

    fn append(&mut self, seq: u64, bytes: &[u8], _: &Index) -> Result<(), ()> {
        if seq != self.0.len() as u64 {
            return Err(());
        }
        self.0.push(bytes.to_vec());
        Ok(())
    }
}

/// A deterministic generator for tests: SHA-256 over a counter.
struct TestRng(u64);

impl TryRng for TestRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut bytes = [0u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut bytes = [0u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        for chunk in dst.chunks_mut(32) {
            self.0 += 1;
            let block: [u8; 32] = Sha256::digest(self.0.to_le_bytes()).into();
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for TestRng {}

fn destination_signer() -> SigningKey {
    SigningKey::from_bytes(&[8u8; 32])
}

fn other_signer() -> SigningKey {
    SigningKey::from_bytes(&[11u8; 32])
}

const SECRET: [u8; 32] = [9u8; 32];

fn destination() -> Destination {
    Destination {
        signing: Signer::public_key(&destination_signer()),
        encryption: pas_package::open::public_key(&SECRET).unwrap(),
    }
}

fn expect(known: Option<Position>) -> Expect {
    Expect {
        genesis: signed::genesis(),
        me: destination(),
        known,
    }
}

/// The example's state at `point`, naming [`DOCUMENT`] as its artefact.
fn example_state(point: Point) -> State {
    let mut state = state(point);
    state.world.artefacts = vec![ArtefactRef {
        digest: Digest::of(DOCUMENT),
        media_type: "application/pdf".into(),
        size: DOCUMENT.len() as u64,
        name: Some("PR-1042.pdf".into()),
    }];
    state.check().unwrap();
    state
}

/// The source's journal of the example up to `point`.
fn source(point: Point) -> Journal<VecStore> {
    signed::write(&journal(point), VecStore::default())
}

/// A package of the source's journal at `point`, after `last` appended the
/// entries that end it, sealed for [`destination`] with generator `seed`.
fn package(
    point: Point,
    seed: u64,
    last: impl FnOnce(&mut Journal<VecStore>, &[u8]) -> u64,
) -> (Vec<u8>, Position) {
    let mut journal = source(point);
    let state = example_state(point).to_bytes();
    let checkpoint = last(&mut journal, &state);
    let head = *journal.position();
    let entries = journal.into_store().0;
    let entries: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
    let contents = Contents {
        genesis: signed::genesis(),
        state: &state,
        checkpoint,
        journal: &entries,
        artefacts: &[(Digest::of(DOCUMENT), DOCUMENT)],
        extensions: &[],
        created_at: AT.0,
    };
    let bytes = seal(
        &contents,
        &signed::writer(),
        &destination(),
        &mut TestRng(seed),
    )
    .unwrap();
    (bytes, head)
}

/// Suspends the source with a handover to `to`, and returns the checkpoint.
fn hand_over(to: [u8; 32]) -> impl FnOnce(&mut Journal<VecStore>, &[u8]) -> u64 {
    move |journal, state| {
        let mut scratch = vec![0u8; MAX_ENTRY_LEN];
        let mut out = vec![0u8; MAX_ENTRY_LEN];
        suspend(
            journal,
            &signed::writer(),
            AT,
            state,
            to,
            &mut scratch,
            &mut out,
        )
        .unwrap()
        .checkpoint
    }
}

fn migrated(point: Point, seed: u64) -> (Vec<u8>, Position) {
    package(point, seed, hand_over(destination().signing))
}

fn accepted(point: Point) -> Verified {
    let (bytes, head) = migrated(point, 1);
    accept::accept(&bytes, &SECRET, &expect(Some(head)), &Accepted::default()).unwrap()
}

#[test]
fn suspending_appends_a_checkpoint_and_fences_the_source() {
    let point = Point::AwaitingApproval;
    let mut journal = source(point);
    let before = *journal.position();
    let mut scratch = vec![0u8; MAX_ENTRY_LEN];
    let mut out = vec![0u8; MAX_ENTRY_LEN];
    let suspended: Suspended = suspend(
        &mut journal,
        &signed::writer(),
        AT,
        &example_state(point).to_bytes(),
        destination().signing,
        &mut scratch,
        &mut out,
    )
    .unwrap();

    assert_eq!(suspended.checkpoint, before.seq);
    assert_eq!(suspended.head, *journal.position());
    assert_eq!(suspended.head.seq, before.seq + 2);
    assert_eq!(suspended.head.epoch, before.epoch + 1);
    assert_eq!(suspended.head.writer, destination().signing);
    // The source can append nothing more; the destination can.
    assert_eq!(
        journal
            .append(
                &signed::writer(),
                AT,
                Body::Message(&[0xa0]),
                &mut scratch,
                &mut out
            )
            .unwrap_err(),
        journal::Error::NotWriter
    );
}

#[test]
fn the_package_of_a_suspended_agent_is_accepted() {
    for point in [
        Point::BeforeApproval,
        Point::AwaitingApproval,
        Point::DuringSubmission,
    ] {
        let (bytes, head) = migrated(point, 1);
        let verified = accept::accept(&bytes, &SECRET, &expect(Some(head)), &Accepted::default())
            .unwrap_or_else(|error| panic!("{point:?}: {error:?}"));
        assert_eq!(verified.manifest.head, head);
        assert_eq!(verified.state, example_state(point));

        // Accepted before at a lower epoch, under another identifier.
        let earlier = [[0u8; 16]];
        let history = Accepted {
            highest_epoch: Some(head.epoch - 1),
            packages: &earlier,
        };
        accept::accept(&bytes, &SECRET, &expect(Some(head)), &history).unwrap();
    }
}

#[test]
fn n_rpl_01_a_package_accepted_before_is_refused() {
    let (bytes, head) = migrated(Point::AwaitingApproval, 1);
    let verified =
        accept::accept(&bytes, &SECRET, &expect(Some(head)), &Accepted::default()).unwrap();
    let ids = [verified.manifest.package_id];
    // The same bytes presented again, by a destination that recorded the
    // acceptance but not yet an epoch for it.
    let history = Accepted {
        highest_epoch: None,
        packages: &ids,
    };
    assert_eq!(
        accept::accept(&bytes, &SECRET, &expect(Some(head)), &history).unwrap_err(),
        accept::Error::Replayed
    );
    // A second package of the same journal, sealed again: a new identifier,
    // the same epoch. Refused by the epoch rule.
    let (again, _) = migrated(Point::AwaitingApproval, 2);
    let history = Accepted {
        highest_epoch: Some(head.epoch),
        packages: &ids,
    };
    assert_eq!(
        accept::accept(&again, &SECRET, &expect(Some(head)), &history).unwrap_err(),
        accept::Error::NotNewer {
            highest: head.epoch,
            found: head.epoch
        }
    );
}

#[test]
fn n_rbk_02_a_package_at_an_epoch_already_accepted_is_refused() {
    let (bytes, head) = migrated(Point::BeforeApproval, 1);
    for highest in [head.epoch, head.epoch + 1, head.epoch + 5] {
        let history = Accepted {
            highest_epoch: Some(highest),
            packages: &[],
        };
        assert_eq!(
            accept::accept(&bytes, &SECRET, &expect(None), &history).unwrap_err(),
            accept::Error::NotNewer {
                highest,
                found: head.epoch
            }
        );
    }
}

#[test]
fn a_package_that_does_not_hand_the_lease_to_this_destination_is_refused() {
    // The journal ends with the checkpoint: nothing was handed over.
    let (bytes, _) = package(Point::AwaitingApproval, 1, |journal, state| {
        let mut scratch = vec![0u8; MAX_ENTRY_LEN];
        let mut out = vec![0u8; MAX_ENTRY_LEN];
        let checkpoint = journal.position().seq;
        journal
            .append(
                &signed::writer(),
                AT,
                Body::Checkpoint {
                    state: Digest(Sha256::digest(state).into()),
                },
                &mut scratch,
                &mut out,
            )
            .unwrap();
        checkpoint
    });
    // The package itself is valid under PAS-0002.
    pas_package::open(&bytes, &SECRET, &expect(None)).unwrap();
    assert_eq!(
        accept::accept(&bytes, &SECRET, &expect(None), &Accepted::default()).unwrap_err(),
        accept::Error::NotHandedToMe
    );

    // The lease is handed to another key, the package sealed for this one.
    let (bytes, _) = package(
        Point::AwaitingApproval,
        1,
        hand_over(Signer::public_key(&other_signer())),
    );
    pas_package::open(&bytes, &SECRET, &expect(None)).unwrap();
    assert_eq!(
        accept::accept(&bytes, &SECRET, &expect(None), &Accepted::default()).unwrap_err(),
        accept::Error::NotHandedToMe
    );
}

#[test]
fn a_package_that_fails_verification_is_refused_as_such() {
    let (mut bytes, head) = migrated(Point::AwaitingApproval, 1);
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    assert!(matches!(
        accept::accept(&bytes, &SECRET, &expect(Some(head)), &Accepted::default()),
        Err(accept::Error::Package(_))
    ));
}

#[test]
fn an_imported_journal_continues_at_the_head_under_the_destination() {
    let verified = accepted(Point::DuringSubmission);
    let head = verified.manifest.head;
    let mut buffer = vec![0u8; MAX_ENTRY_LEN];
    let mut journal = import(
        VecStore::default(),
        signed::genesis(),
        &verified.journal,
        &head,
        &mut buffer,
    )
    .unwrap();
    assert_eq!(*journal.position(), head);
    assert_eq!(journal.store().0, verified.journal);
    // The submission's intent is still open.
    let open: Vec<_> = journal
        .open_intents()
        .as_slice()
        .iter()
        .map(|o| o.key)
        .collect();
    assert_eq!(open, [SUBMIT_KEY]);

    let mut scratch = vec![0u8; MAX_ENTRY_LEN];
    let mut out = vec![0u8; MAX_ENTRY_LEN];
    let appended = journal
        .append(
            &destination_signer(),
            AT,
            Body::Message(&[0xa0]),
            &mut scratch,
            &mut out,
        )
        .unwrap();
    assert_eq!(appended.seq, head.seq);
}

#[test]
fn an_import_into_a_store_that_is_not_empty_or_short_of_the_head_is_refused() {
    let verified = accepted(Point::AwaitingApproval);
    let head = verified.manifest.head;
    let mut buffer = vec![0u8; MAX_ENTRY_LEN];

    // An import that stopped half way.
    let half = VecStore(verified.journal[..3].to_vec());
    assert_eq!(
        import(
            half,
            signed::genesis(),
            &verified.journal,
            &head,
            &mut buffer
        )
        .unwrap_err(),
        journal::Error::NotEmpty
    );

    // Entries cut from the end.
    let short = &verified.journal[..verified.journal.len() - 1];
    assert_eq!(
        import(
            VecStore::default(),
            signed::genesis(),
            short,
            &head,
            &mut buffer
        )
        .unwrap_err(),
        journal::Error::Truncated {
            known: head.seq,
            found: head.seq - 1
        }
    );

    // A head the entries do not reach.
    let mut other = head;
    other.prev = Digest([7; 32]);
    assert_eq!(
        import(
            VecStore::default(),
            signed::genesis(),
            &verified.journal,
            &other,
            &mut buffer
        )
        .unwrap_err(),
        journal::Error::Diverged { seq: head.seq }
    );
}

#[test]
fn each_class_is_reconciled_as_written() {
    let intended = EffectStatus::Intended;
    assert_eq!(
        decide(EffectClass::PureRead, &intended),
        Some(Decision::Repeat)
    );
    assert_eq!(
        decide(EffectClass::Idempotent, &intended),
        Some(Decision::LookUp {
            if_absent: Absent::Resend
        })
    );
    assert_eq!(
        decide(EffectClass::Compensable, &intended),
        Some(Decision::LookUp {
            if_absent: Absent::NeedsHuman
        })
    );
    assert_eq!(
        decide(EffectClass::AtMostOnce, &intended),
        Some(Decision::NeedsHuman)
    );
    // Waiting for a human stays so, whatever the class.
    for class in [
        EffectClass::PureRead,
        EffectClass::Idempotent,
        EffectClass::Compensable,
        EffectClass::AtMostOnce,
    ] {
        assert_eq!(
            decide(class, &EffectStatus::NeedsHuman),
            Some(Decision::NeedsHuman)
        );
        assert_eq!(
            decide(class, &EffectStatus::Confirmed { at: JournalSeq(1) }),
            None
        );
    }
}

#[test]
fn the_open_submission_is_looked_up_before_anything_else() {
    let verified = accepted(Point::DuringSubmission);
    let mut buffer = vec![0u8; MAX_ENTRY_LEN];
    let journal = import(
        VecStore::default(),
        signed::genesis(),
        &verified.journal,
        &verified.manifest.head,
        &mut buffer,
    )
    .unwrap();
    let decisions = reconcile::reconcile(&verified.state, journal.open_intents()).unwrap();
    assert_eq!(
        decisions,
        [Open {
            seq: 15,
            key: SUBMIT_KEY,
            class: EffectClass::Idempotent,
            decision: Decision::LookUp {
                if_absent: Absent::Resend
            },
        }]
    );

    // Two identical copies decide the same way.
    let copy = accepted(Point::DuringSubmission);
    assert_eq!(
        reconcile::reconcile(&copy.state, journal.open_intents()).unwrap(),
        decisions
    );

    // Nothing is open before the submission.
    let before = accepted(Point::AwaitingApproval);
    let journal = import(
        VecStore::default(),
        signed::genesis(),
        &before.journal,
        &before.manifest.head,
        &mut buffer,
    )
    .unwrap();
    assert!(
        reconcile::reconcile(&before.state, journal.open_intents())
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_state_that_disagrees_with_the_journal_about_open_intents_decides_nothing() {
    let verified = accepted(Point::DuringSubmission);
    let mut buffer = vec![0u8; MAX_ENTRY_LEN];
    let journal = import(
        VecStore::default(),
        signed::genesis(),
        &verified.journal,
        &verified.manifest.head,
        &mut buffer,
    )
    .unwrap();

    // The state says the submission is confirmed; the journal has no result.
    let mut state = verified.state.clone();
    let submission = state
        .transactions
        .effects
        .iter_mut()
        .find(|effect| effect.key == SUBMIT_KEY)
        .unwrap();
    submission.status = EffectStatus::Confirmed { at: JournalSeq(16) };
    assert_eq!(
        reconcile::reconcile(&state, journal.open_intents()).unwrap_err(),
        reconcile::Error::NotInState { seq: 15 }
    );

    // The state has an open effect whose intent the journal answered.
    let mut state = verified.state.clone();
    let mut read = state.transactions.effects[0].clone();
    assert_ne!(read.key, SUBMIT_KEY);
    read.status = EffectStatus::Intended;
    let at = read.intent_at.0;
    state.transactions.effects[0] = read;
    assert_eq!(
        reconcile::reconcile(&state, journal.open_intents()).unwrap_err(),
        reconcile::Error::NotInJournal { seq: at }
    );
}

#[test]
fn a_grant_is_carried_only_while_it_holds() {
    let grants = example_state(Point::AwaitingApproval).capabilities.grants;
    assert!(grants.len() >= 2);
    let all_carried: Vec<_> = grants
        .iter()
        .map(|grant| (grant.id, Disposition::Carried))
        .collect();
    assert_eq!(rebind(&grants, AT), all_carried);

    // At and after its end, a grant that expires ends.
    let (index, end) = grants
        .iter()
        .enumerate()
        .find_map(|(index, grant)| grant.expires_at.map(|end| (index, end)))
        .unwrap();
    for now in [end, Timestamp(end.0 + 1)] {
        let dispositions = rebind(&grants, now);
        assert_eq!(dispositions[index].1, Disposition::Ended);
        assert_eq!(
            dispositions
                .iter()
                .filter(|(_, d)| *d == Disposition::Ended)
                .count(),
            grants
                .iter()
                .filter(|grant| grant.expires_at.is_some_and(|e| e <= now))
                .count()
        );
    }

    // A revoked grant and a grant bound to a device end.
    let mut revoked = grants.clone();
    revoked[0].revoked_at = Some(JournalSeq(3));
    assert_eq!(rebind(&revoked, AT)[0].1, Disposition::Ended);
    let mut device = grants.clone();
    device[1].binding = Binding::Device;
    assert_eq!(rebind(&device, AT)[1].1, Disposition::Ended);
    assert_eq!(rebind(&device, AT)[0].1, Disposition::Carried);
}

#[test]
fn n_priv_01_an_offer_bounds_a_carried_grant_and_never_widens_it() {
    let grants = example_state(Point::AwaitingApproval).capabilities.grants;
    let carried = grants
        .iter()
        .find(|grant| grant.limit.is_some() && grant.expires_at.is_some())
        .unwrap()
        .clone();
    let limit = carried.limit.clone().unwrap();
    let end = carried.expires_at.unwrap();

    // No offer, or an offer equal to the grant: carried as it is.
    assert_eq!(bound(&carried, None), carried);
    assert_eq!(bound(&carried, Some(&carried)), carried);

    // Wider in every dimension: nothing is gained.
    let mut wider = carried.clone();
    wider.tools.push(ToolId::new("erp.vendor.create"));
    wider.limit.as_mut().unwrap().amount = limit.amount * 10;
    wider.expires_at = None;
    assert_eq!(bound(&carried, Some(&wider)), carried);
    let mut no_limit = carried.clone();
    no_limit.limit = None;
    assert_eq!(bound(&carried, Some(&no_limit)), carried);

    // Narrower in every dimension: narrowed to the offer.
    let mut narrower = carried.clone();
    narrower.tools.truncate(1);
    narrower.limit.as_mut().unwrap().amount = limit.amount / 2;
    narrower.expires_at = Some(Timestamp(end.0 - 1));
    assert_eq!(bound(&carried, Some(&narrower)), narrower);

    // Mixed: fewer tools, a higher limit and a later expiry. Only the tools
    // narrow.
    let mut mixed = carried.clone();
    mixed.tools.truncate(1);
    mixed.limit.as_mut().unwrap().amount = limit.amount * 2;
    mixed.expires_at = Some(Timestamp(end.0 + 1));
    let mut expected = carried.clone();
    expected.tools.truncate(1);
    assert_eq!(bound(&carried, Some(&mixed)), expected);

    // A limit in another unit cannot be compared and leaves the carried one.
    let mut other_unit = carried.clone();
    other_unit.limit = Some(Quantity {
        unit: Unit::Calls,
        amount: 1,
    });
    assert_eq!(bound(&carried, Some(&other_unit)), carried);

    // A grant without a limit or an expiry takes the offer's.
    let mut open = carried.clone();
    open.limit = None;
    open.expires_at = None;
    assert_eq!(bound(&open, Some(&carried)), carried);
}
