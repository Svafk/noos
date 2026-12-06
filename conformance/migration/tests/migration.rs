//! One migration of the procurement agent between two node processes, at
//! each of its three migration points, and the cases that follow from it:
//! N-FLT-08 (first series), N-DUP-01, N-RPL-01, N-RBK-02, N-FLT-07 and the
//! abort path of N-FLT-02 with a destination process.

mod common;

use std::fs;

use common::*;
use enterprise_procurement::Point;
use pas_conformance_testbed::Fault;
use pas_conformance_testbed::wire::{Call, Refused, Reply};
use pas_journal::entry::Body;
use pas_journal::envelope::Signer;
use pas_lease::authority::{Outcome, State as Lease};
use pas_lease::request::{Entries, Operation};
use pas_package::{Contents, Expect};
use pas_runtime_reference::keys::{OsRng, genesis, source};

#[test]
fn n_flt_08_migrates_before_approval() {
    migrate("before", Point::BeforeApproval, |_| {});
}

#[test]
fn n_flt_08_migrates_while_approval_is_pending() {
    migrate("awaiting", Point::AwaitingApproval, |_| {});
}

#[test]
fn n_dup_01_migrates_after_the_erp_committed_without_a_journaled_result() {
    // The ERP made the submission and its answer was lost: the destination
    // finds it by key and does not submit again.
    migrate("committed", Point::DuringSubmission, |testbed| {
        testbed.approver.grant();
        testbed.erp.fail_next_write(Fault::LoseReply);
    });
}

#[test]
fn n_flt_08_migrates_during_a_submission_that_never_reached_the_erp() {
    // The twin of N-DUP-01: the ERP never saw the call, so the destination
    // sends it again under the same key.
    migrate("lost", Point::DuringSubmission, |testbed| {
        testbed.approver.grant();
        testbed.erp.fail_next_write(Fault::NeverArrives);
    });
}

#[test]
fn an_aborted_handover_leaves_the_source_writing_and_the_destination_stale() {
    let world = World::new("abort");
    world.testbed().approver.grant();
    let source_key = Signer::public_key(&source());

    // Between the abort and the source's first renewal, a renewal that does
    // not carry the certified transfer is refused.
    let mut empty_renewal = None;
    let exit = world.run(Point::BeforeApproval, true, &mut |testbed, _, reply| {
        if let Reply::Accepted {
            outcome: Outcome::Aborted { epoch, .. },
            ..
        } = reply
        {
            let at = testbed.clock().now();
            let request = lease_request(
                &source(),
                *epoch,
                at,
                Operation::Renew {
                    instance: SOURCE_INSTANCE,
                    entries: Entries::List(&[]),
                },
            );
            empty_renewal = Some(testbed.handle(&Call::Lease(request)));
            testbed.clock().advance(1);
        }
    });
    assert_eq!(exit.code, DONE, "source");
    assert_eq!(exit.outcome, "done aborted");
    assert_eq!(empty_renewal, Some(Reply::Refused(Refused::WrongEntry)));

    // The renewal with the certified transfer was taken: the source holds
    // the lease in epoch 3, and the authority's head is past the transfer.
    let record = world.record();
    assert_eq!(record.epoch, 3);
    assert_eq!(record.writer, source_key);
    assert!(matches!(record.state, Lease::Active { instance, .. } if instance == SOURCE_INSTANCE));
    let entries = world.journal("source", None);
    let mut position = genesis(authority());
    let mut transfer = None;
    for bytes in &entries {
        let sealed = position.accept(bytes).unwrap();
        if matches!(sealed.entry.body, Body::CertifiedTransfer { .. }) {
            transfer = Some(sealed.entry.header.seq);
        }
    }
    assert!(record.head.seq > transfer.unwrap());
    assert_eq!(record.head.epoch, 3);

    // The destination's package no longer leads to the authority's head.
    let exit = world.receive("package", false, &mut nothing);
    assert_eq!(exit.code, REFUSED, "destination");
    assert_eq!(exit.outcome, "refused head-mismatch");

    // An activation sent late by the destination is refused as stale.
    let mut testbed = world.testbed();
    let at = testbed.clock().now();
    let late = lease_request(
        &destination().signer,
        2,
        at,
        Operation::Activate {
            instance: DESTINATION_INSTANCE,
        },
    );
    assert_eq!(
        testbed.handle(&Call::Lease(late)),
        Reply::Refused(Refused::StaleEpoch { current: 3 })
    );
    assert_eq!(testbed.erp.writes_of("erp.requisition.submit"), 1);
    assert_eq!(testbed.erp.writes_of("erp.audit.append"), 1);
}

/// A source that migrated before approval, and a destination that accepted
/// the package and journaled its acceptance, then stopped before reporting
/// it: the authority's head is still the package's.
fn accepted_and_stopped(name: &str) -> World {
    let world = World::new(name);
    assert_eq!(
        world.run(Point::BeforeApproval, false, &mut nothing).code,
        DONE
    );
    let exit = world.receive("package", true, &mut nothing);
    assert_eq!(exit.code, STOPPED, "the package is accepted");
    assert_eq!(exit.outcome, "stopped accept");
    world
}

#[test]
fn n_rpl_01_a_package_accepted_before_is_refused() {
    let world = accepted_and_stopped("replay");
    let length = world.journal("destination", None).len();

    let exit = world.receive("package", false, &mut nothing);
    assert_eq!(exit.code, REFUSED);
    assert_eq!(exit.outcome, "refused replayed");
    assert_eq!(world.journal("destination", None).len(), length);
    assert_eq!(world.testbed().erp.writes_of("erp.requisition.submit"), 0);
}

#[test]
fn n_rbk_02_a_package_at_an_epoch_already_accepted_is_refused() {
    let world = accepted_and_stopped("epoch");
    let length = world.journal("destination", None).len();

    // The same contents, sealed again by the source: a valid package with
    // a new identifier, at the epoch the destination has already taken.
    let verified = world.opened();
    let state = verified.state.to_bytes();
    let journal: Vec<&[u8]> = verified.journal.iter().map(Vec::as_slice).collect();
    let artefacts: Vec<_> = verified
        .artefacts
        .iter()
        .map(|(digest, bytes)| (*digest, bytes.as_slice()))
        .collect();
    let contents = Contents {
        genesis: genesis(authority()),
        state: &state,
        checkpoint: verified.manifest.checkpoint,
        journal: &journal,
        artefacts: &artefacts,
        extensions: &[],
        created_at: verified.manifest.created_at,
    };
    let to = destination();
    let again = pas_package::seal(&contents, &source(), &to.destination, &mut OsRng).unwrap();
    fs::write(world.path("again"), &again).unwrap();
    let reopened = pas_package::open(
        &again,
        &to.secret,
        &Expect {
            genesis: genesis(authority()),
            me: to.destination,
            known: Some(world.record().head.with_authority(authority())),
        },
    )
    .unwrap();
    assert_ne!(reopened.manifest.package_id, verified.manifest.package_id);

    let exit = world.receive("again", false, &mut nothing);
    assert_eq!(exit.code, REFUSED);
    assert_eq!(exit.outcome, "refused not-newer");
    assert_eq!(world.journal("destination", None).len(), length);
}

#[test]
fn n_flt_07_a_half_written_package_is_not_taken_and_a_full_one_is_taken_once() {
    let world = World::new("half");
    assert_eq!(
        world.run(Point::BeforeApproval, false, &mut nothing).code,
        DONE
    );
    let whole = world.package();
    let package = world.opened().manifest.package_id;

    // The delivery stopped half way: the file holds half the package, and
    // a temporary file of an earlier copy is left in the destination's
    // directory.
    fs::write(world.path("half"), &whole[..whole.len() / 2]).unwrap();
    fs::create_dir_all(world.path("destination")).unwrap();
    fs::write(
        world.path("destination").join("package.partial"),
        &whole[..whole.len() / 3],
    )
    .unwrap();
    let exit = world.receive("half", false, &mut nothing);
    assert_eq!(exit.code, REFUSED);
    assert!(!world.path("destination").join("journal").exists());
    assert!(!world.path("destination").join("accepted").exists());

    // The complete redelivery is taken, once.
    world.testbed().approver.grant();
    assert_eq!(world.receive("package", false, &mut nothing).code, DONE);
    check_completed(&world, package);
    assert_eq!(world.receive("package", false, &mut nothing).code, REFUSED);
    assert_eq!(world.testbed().erp.writes_of("erp.requisition.submit"), 1);
}
