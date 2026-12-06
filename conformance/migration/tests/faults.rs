//! Processes that stop or are killed during a migration, and start again:
//! N-FLT-03 (each boundary of PAS-0003 §3, on each side), N-FLT-01 (the
//! source killed after the handover began) and N-FLT-08's second series
//! (the source killed right after the ERP committed the submission).
//!
//! A node asked to stop with `--stop-after` has written everything before
//! the point and nothing after it. The test kills a node instead where the
//! difference matters: at the activation, it shows that a kill there leaves
//! what the stop leaves.

mod common;

use std::fs;
use std::path::Path;

use common::*;
use enterprise_procurement::Point;
use pas_conformance_testbed::Fault;
use pas_conformance_testbed::wire::{Call, Reply};
use pas_journal::envelope::Signer;
use pas_lease::authority::{Outcome, State as Lease};
use pas_runtime_reference::keys::source;

/// The source's points, in the order it passes them.
const SOURCE_STOPS: [&str; 3] = ["quiescence", "fence", "handover"];

/// The destination's points, in the order it passes them.
const DESTINATION_STOPS: [&str; 7] = [
    "store",
    "verify",
    "import",
    "activate",
    "accept",
    "rebind",
    "reconcile",
];

/// The source's command line for `restart`, with the same plan as `run`.
fn restart_source(world: &World, point: Option<Point>, abort: bool, kill: Kill<'_>) -> Exit {
    let mut arguments = world.source_arguments(point);
    if abort {
        arguments.push("--abort".into());
    }
    world.launch("restart", arguments, None, &mut nothing, kill)
}

fn restart_destination(world: &World) -> Exit {
    world.launch(
        "restart",
        world.destination_arguments("package"),
        None,
        &mut nothing,
        &mut never,
    )
}

#[test]
fn n_flt_03_a_source_stopped_at_each_boundary_goes_on_when_started_again() {
    for stop in SOURCE_STOPS {
        let world = World::new(&format!("source-{stop}"));
        let exit = world.launch(
            "run",
            world.source_arguments(Some(Point::BeforeApproval)),
            Some(stop),
            &mut nothing,
            &mut never,
        );
        assert_eq!(exit.code, STOPPED, "{stop}");
        assert_eq!(exit.outcome, format!("stopped {stop}"));
        assert!(!world.path("package").exists(), "{stop}: no package yet");

        // Before step 5 the source still holds the lease; after it, no
        // instance does.
        let record = world.record();
        if stop == "handover" {
            assert!(matches!(record.state, Lease::Pending { .. }), "{stop}");
            assert_eq!(record.epoch, 2, "{stop}");
        } else {
            assert!(
                matches!(record.state, Lease::Active { instance, .. } if instance == SOURCE_INSTANCE),
                "{stop}"
            );
            assert_eq!(record.epoch, 1, "{stop}");
        }

        let exit = restart_source(&world, Some(Point::BeforeApproval), false, &mut never);
        assert_eq!(exit.code, DONE, "{stop}: restart");
        assert_eq!(exit.outcome, "done migrated");
        let package = world.opened().manifest.package_id;

        world.testbed().approver.grant();
        let exit = world.receive("package", false, &mut nothing);
        assert_eq!(exit.code, DONE, "{stop}: destination");
        check_completed(&world, package);
    }
}

#[test]
fn n_flt_03_a_destination_stopped_at_each_boundary_goes_on_when_started_again() {
    // The migration during the submission whose answer was lost: the
    // stops after step 12 fall before and after the reconciliation that
    // finds the requisition by its key.
    for stop in DESTINATION_STOPS {
        let world = World::new(&format!("destination-{stop}"));
        {
            let mut testbed = world.testbed();
            testbed.approver.grant();
            testbed.erp.fail_next_write(Fault::LoseReply);
        }
        assert_eq!(
            world.run(Point::DuringSubmission, false, &mut nothing).code,
            DONE
        );
        let package = world.opened().manifest.package_id;

        let exit = world.launch(
            "receive",
            world.destination_arguments("package"),
            Some(stop),
            &mut nothing,
            &mut never,
        );
        assert_eq!(exit.code, STOPPED, "{stop}");
        assert_eq!(exit.outcome, format!("stopped {stop}"));
        assert_eq!(
            writes(&world),
            (1, 0),
            "{stop}: nothing more before step 13"
        );

        let exit = restart_destination(&world);
        assert_eq!(exit.code, DONE, "{stop}: restart");
        assert_eq!(exit.outcome, "done finished");
        check_completed(&world, package);

        // Started once more, the destination holds the lease and finds the
        // plan finished: nothing reaches the ERP.
        let exit = restart_destination(&world);
        assert_eq!(exit.code, DONE, "{stop}: second restart");
        assert_eq!(writes(&world), (1, 1), "{stop}");
    }
}

/// Copies the directory `from` to `to`, files only, as a backup would.
fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// A migration during the submission whose answer was lost, with the
/// destination stopped at `stop`.
fn destination_stopped_at(name: &str, stop: &str) -> World {
    let world = World::new(name);
    {
        let mut testbed = world.testbed();
        testbed.approver.grant();
        testbed.erp.fail_next_write(Fault::LoseReply);
    }
    assert_eq!(
        world.run(Point::DuringSubmission, false, &mut nothing).code,
        DONE
    );
    let exit = world.launch(
        "receive",
        world.destination_arguments("package"),
        Some(stop),
        &mut nothing,
        &mut never,
    );
    assert_eq!(exit.code, STOPPED);
    world
}

#[test]
fn n_flt_03_a_destination_whose_journal_is_gone_imports_it_again_only_before_reporting() {
    // Stopped after its activation, the authority's head is still the
    // package's: the destination imports the journal again from the
    // package it kept and goes on.
    let world = destination_stopped_at("gone-before", "activate");
    let package = world.opened().manifest.package_id;
    fs::remove_dir_all(world.path("destination").join("journal")).unwrap();
    let exit = restart_destination(&world);
    assert_eq!(exit.code, DONE);
    check_completed(&world, package);

    // Stopped after the reconciliation, the authority has seen its entries
    // after the package: the package cannot give them back, and the
    // destination goes no further.
    let world = destination_stopped_at("gone-after", "reconcile");
    assert!(world.record().head.seq > world.opened().manifest.head.seq);
    let effects = world.testbed().erp.ledger().len();
    fs::remove_dir_all(world.path("destination").join("journal")).unwrap();
    let exit = restart_destination(&world);
    assert_eq!(exit.code, FAILED);
    assert_eq!(exit.outcome, "failed");
    assert_eq!(world.testbed().erp.ledger().len(), effects);
}

#[test]
fn n_flt_03_a_destination_whose_journal_is_rolled_back_goes_no_further() {
    // A copy of the destination's journal taken before it reported its
    // acceptance replaces the journal after it did: the store ends before
    // the authority's head, and is left as it is.
    let world = destination_stopped_at("rolled-back", "activate");
    let journal = world.path("destination").join("journal");
    copy_dir(&journal, &world.path("earlier"));
    let exit = world.launch(
        "restart",
        world.destination_arguments("package"),
        Some("reconcile"),
        &mut nothing,
        &mut never,
    );
    assert_eq!(exit.code, STOPPED);
    let effects = world.testbed().erp.ledger().len();
    assert!(world.record().head.seq > world.opened().manifest.head.seq);

    fs::remove_dir_all(&journal).unwrap();
    copy_dir(&world.path("earlier"), &journal);
    let length = fs::read_dir(&journal).unwrap().count();
    let exit = restart_destination(&world);
    assert_eq!(exit.code, FAILED);
    assert_eq!(exit.outcome, "failed");
    assert!(exit.stderr.contains("Truncated"), "{}", exit.stderr);
    assert_eq!(world.testbed().erp.ledger().len(), effects);
    assert_eq!(fs::read_dir(&journal).unwrap().count(), length);
}

#[test]
fn n_flt_03_a_destination_killed_at_the_activation_is_left_as_the_stop_leaves_it() {
    // Killed when the authority has accepted the activation and before the
    // destination learns it: the lease is the destination's, and nothing
    // records the package as accepted (luke, #485).
    let mut left = Vec::new();
    for kill in [false, true] {
        let world = World::new(if kill {
            "kill-activate"
        } else {
            "stop-activate"
        });
        assert_eq!(
            world.run(Point::BeforeApproval, false, &mut nothing).code,
            DONE
        );
        let package = world.opened().manifest.package_id;
        world.testbed().approver.grant();

        let exit = if kill {
            world.launch(
                "receive",
                world.destination_arguments("package"),
                None,
                &mut nothing,
                &mut |_, reply| {
                    matches!(
                        reply,
                        Reply::Accepted {
                            outcome: Outcome::Activated { .. },
                            ..
                        }
                    )
                },
            )
        } else {
            world.launch(
                "receive",
                world.destination_arguments("package"),
                Some("activate"),
                &mut nothing,
                &mut never,
            )
        };
        assert_eq!(exit.code, if kill { KILLED } else { STOPPED });

        let record = world.record();
        assert!(
            matches!(record.state, Lease::Active { instance, .. } if instance == DESTINATION_INSTANCE)
        );
        let accepted = world.path("destination").join("accepted").exists();
        let length = world.journal("destination", None).len();
        left.push((record.epoch, record.head.seq, accepted, length));

        // Started again, it does not activate a second time: it holds the
        // lease, records the package and goes on.
        let exit = restart_destination(&world);
        assert_eq!(exit.code, DONE, "restart after kill: {kill}");
        check_completed(&world, package);
    }
    assert_eq!(left[0], left[1], "the kill leaves what the stop leaves");
    assert!(!left[0].2, "the package is not yet recorded as accepted");
}

#[test]
fn n_flt_01_a_source_killed_after_the_handover_began_delivers_again_and_one_holder_remains() {
    let world = World::new("handover-kill");
    let exit = world.launch(
        "run",
        world.source_arguments(Some(Point::BeforeApproval)),
        None,
        &mut nothing,
        &mut |_, reply| {
            matches!(
                reply,
                Reply::Accepted {
                    outcome: Outcome::HandoverBegun { .. },
                    ..
                }
            )
        },
    );
    assert_eq!(exit.code, KILLED);
    assert!(!world.path("package").exists());

    // While the outcome is undecided no instance holds the lease, and
    // neither side acts.
    let record = world.record();
    assert!(matches!(record.state, Lease::Pending { .. }));
    let effects = world.testbed().erp.ledger().len();

    let exit = restart_source(&world, Some(Point::BeforeApproval), false, &mut never);
    assert_eq!(exit.code, DONE);
    assert_eq!(exit.outcome, "done migrated");
    assert_eq!(world.testbed().erp.ledger().len(), effects);
    let package = world.opened().manifest.package_id;

    world.testbed().approver.grant();
    assert_eq!(world.receive("package", false, &mut nothing).code, DONE);
    check_completed(&world, package);

    // Repeating the transfer changes nothing: the source finds the lease
    // taken, and the destination refuses the package it took, whose head
    // the authority's has passed.
    let ledger = world.testbed().erp.ledger().len();
    let exit = restart_source(&world, Some(Point::BeforeApproval), false, &mut never);
    assert_eq!(exit.code, AUTHORITY);
    assert_eq!(exit.outcome, "superseded");
    let exit = world.receive("package", false, &mut nothing);
    assert_eq!(exit.code, REFUSED);
    assert_eq!(exit.outcome, "refused head-mismatch");
    assert_eq!(world.testbed().erp.ledger().len(), ledger);
    assert_eq!(world.record().epoch, 2);
}

#[test]
fn n_flt_01_a_source_killed_after_the_handover_began_may_abort_instead() {
    let world = World::new("handover-abort");
    world.testbed().approver.grant();
    let exit = world.launch(
        "run",
        world.source_arguments(Some(Point::BeforeApproval)),
        None,
        &mut nothing,
        &mut |_, reply| {
            matches!(
                reply,
                Reply::Accepted {
                    outcome: Outcome::HandoverBegun { .. },
                    ..
                }
            )
        },
    );
    assert_eq!(exit.code, KILLED);

    let exit = restart_source(&world, Some(Point::BeforeApproval), true, &mut never);
    assert_eq!(exit.code, DONE);
    assert_eq!(exit.outcome, "done aborted");
    assert_eq!(writes(&world), (1, 1));

    // The source holds the lease in epoch 3; epoch 2 is never used.
    let record = world.record();
    assert_eq!(record.epoch, 3);
    assert_eq!(record.writer, Signer::public_key(&source()));
    assert!(matches!(record.state, Lease::Active { instance, .. } if instance == SOURCE_INSTANCE));
}

/// Kills the source when the testbed has answered the submission: the ERP
/// has committed it and the source never learns the answer.
fn kill_after_the_submission(call: &Call, _: &Reply) -> bool {
    is_erp_call(call, "erp.requisition.submit")
}

#[test]
fn n_flt_08_a_source_killed_after_the_erp_committed_migrates_when_started_again() {
    let world = World::new("committed-kill-migrate");
    world.testbed().approver.grant();
    let exit = world.launch(
        "run",
        world.source_arguments(None),
        None,
        &mut nothing,
        &mut kill_after_the_submission,
    );
    assert_eq!(exit.code, KILLED);
    assert_eq!(writes(&world), (1, 0));

    // Started again, the source finds the submission's intent open and
    // migrates there: the destination finds the requisition by its key.
    let exit = restart_source(&world, Some(Point::DuringSubmission), false, &mut never);
    assert_eq!(exit.code, DONE);
    assert_eq!(exit.outcome, "done migrated");
    assert_eq!(writes(&world), (1, 0));
    let package = world.opened().manifest.package_id;
    assert_eq!(world.receive("package", false, &mut nothing).code, DONE);
    check_completed(&world, package);
}

#[test]
fn n_flt_08_a_source_killed_after_the_erp_committed_finishes_when_started_again() {
    // The twin: started again without a migration, the source reconciles
    // the submission itself, by its key.
    let world = World::new("committed-kill-finish");
    world.testbed().approver.grant();
    let exit = world.launch(
        "run",
        world.source_arguments(None),
        None,
        &mut nothing,
        &mut kill_after_the_submission,
    );
    assert_eq!(exit.code, KILLED);

    let exit = restart_source(&world, None, false, &mut never);
    assert_eq!(exit.code, DONE);
    assert_eq!(exit.outcome, "done finished");
    assert_eq!(writes(&world), (1, 1));
    let testbed = world.testbed();
    assert_eq!(testbed.approver.decided().len(), 1);
    assert!(testbed.approver.decided()[0].2);
}
