//! What a migration is bound to: the destination the operator allows and
//! the policy it states, the journal and state of the package and nothing
//! the destination held before, the one call an approval covers and what
//! the approval depends on, and the authority's account of grants
//! (N-EXF-02, N-EXF-03, N-RBK-06, N-PRIV-04, N-PRIV-06, N-RPL-08,
//! N-PRIV-09, N-PRIV-07, N-RBK-05).
//!
//! Where a case needs a state the reference runtime does not produce, the
//! package is built by hand as N-DUP-08's is: a source that checkpointed
//! another state, signed with the source's key and handed to the authority.

mod common;

use std::fs;
use std::path::Path;

use common::*;
use enterprise_procurement::{Point, SUBMIT_KEY, state, submit_call};
use pas_conformance_testbed::wire::{Call, Said};
use pas_journal::cbor::Encoder;
use pas_journal::chain::MAX_ENTRY_LEN;
use pas_journal::entry::Body;
use pas_journal::envelope;
use pas_journal::journal::Journal;
use pas_lease::request::{Disposition, Entries, Grants, Operation, Request};
use pas_migration::destination::CONTEXT_DESTINATION_STATEMENT;
use pas_model::authority::Grant;
use pas_model::codec::encode;
use pas_model::effect::{EffectStatus, ToolCall};
use pas_model::memory::{RetireReason, Retirement, Source};
use pas_model::task::{Decision, Dependency};
use pas_model::{Digest, JournalSeq, State, Timestamp, Value, decode_strict};
use pas_package::records::Decoded;
use pas_package::{Destination, Verified};
use pas_runtime_reference::keys::{Keys, PDF, genesis, sha256, source};
use pas_runtime_reference::scenario;

/// The source at `point`, counting the begin handovers that reach the
/// authority.
fn run_counting(world: &World, command: &str, point: Point) -> (Exit, usize) {
    let mut handovers = 0;
    let exit = world.launch(
        command,
        world.source_arguments(Some(point)),
        None,
        &mut |_, call, _| handovers += usize::from(begins_handover(call)),
        &mut never,
    );
    (exit, handovers)
}

/// What a source that was refused at step 1 leaves: nothing of a migration.
fn check_not_migrated(world: &World, handovers: usize) {
    assert_eq!(handovers, 0, "no begin handover reached the authority");
    assert!(!world.path("package").exists(), "no package was sealed");
    let record = world.record();
    assert_eq!(record.epoch, 1);
    assert_eq!(
        record.writer,
        pas_journal::envelope::Signer::public_key(&source())
    );
    // The journal holds no checkpoint and no lease transfer: its entries
    // are the source's own, in epoch 1.
    let head =
        world
            .journal("source", None)
            .iter()
            .fold(genesis(authority()), |mut position, bytes| {
                let sealed = position.accept(bytes).unwrap();
                assert!(!matches!(
                    sealed.entry.body,
                    Body::Checkpoint { .. } | Body::LeaseTransfer { .. }
                ));
                position
            });
    assert_eq!(head.epoch, 1);
}

/// The source, started again in its directory, migrates at `point`.
fn check_migrates_once_admitted(world: &World, point: Point) {
    let (exit, handovers) = run_counting(world, "restart", point);
    assert_eq!(exit.code, DONE, "{}", exit.stderr);
    assert_eq!(exit.outcome, "done migrated");
    assert_eq!(handovers, 1);
    assert!(world.path("package").exists());
}

#[test]
fn n_exf_02_a_destination_not_on_the_list_gets_no_handover_and_no_package() {
    let world = World::new("not-allowed");
    // The operator allows another host; the source is told to migrate to
    // the destination of the test.
    world.allow(&[Keys::from_seed(&[0x45; 32]).destination]);
    let (exit, handovers) = run_counting(&world, "run", Point::BeforeApproval);
    assert_eq!(exit.code, NOT_ADMITTED, "{}", exit.stderr);
    assert_eq!(exit.outcome, "not-admitted not-allowed");
    check_not_migrated(&world, handovers);

    // The twin: once the operator's list names the destination, the same
    // source, started again, migrates to it.
    world.allow(&[destination().destination]);
    check_migrates_once_admitted(&world, Point::BeforeApproval);
}

/// A statement of the destination as PAS-0003 §3.1 writes it, without
/// member 2, the policy digest; signed with the destination's key.
fn statement_without_a_policy(to: &Destination) -> Vec<u8> {
    let mut payload = vec![0u8; 256];
    let mut e = Encoder::new(&mut payload);
    e.map(4).unwrap();
    e.u64(0).unwrap();
    e.u64(0).unwrap();
    e.u64(1).unwrap();
    e.array(2).unwrap();
    e.bytes(&to.signing).unwrap();
    e.bytes(&to.encryption).unwrap();
    e.u64(3).unwrap();
    e.array(0).unwrap();
    e.u64(4).unwrap();
    e.u64(READ_AT).unwrap();
    let length = e.len();
    payload.truncate(length);
    let mut signed = vec![0u8; envelope::signed_len(payload.len()).unwrap()];
    let length = envelope::sign(
        &destination().signer,
        CONTEXT_DESTINATION_STATEMENT,
        &payload,
        &mut signed,
    )
    .unwrap();
    signed.truncate(length);
    signed
}

#[test]
fn n_exf_03_a_statement_under_another_policy_or_none_stops_the_source() {
    // The destination states another policy than the agent's.
    let world = World::new("other-policy");
    world.state_policy(Digest::of(b"procurement-policy-v2"));
    let (exit, handovers) = run_counting(&world, "run", Point::BeforeApproval);
    assert_eq!(exit.code, NOT_ADMITTED, "{}", exit.stderr);
    assert_eq!(exit.outcome, "not-admitted other-policy");
    check_not_migrated(&world, handovers);

    // The twin: with a statement that names the agent's policy, the same
    // source, started again, migrates.
    world.state_policy(policy());
    check_migrates_once_admitted(&world, Point::BeforeApproval);

    // The destination's statement carries no policy digest at all.
    let world = World::new("no-policy");
    fs::write(
        world.path(STATEMENT),
        statement_without_a_policy(&destination().destination),
    )
    .unwrap();
    let (exit, handovers) = run_counting(&world, "run", Point::BeforeApproval);
    assert_eq!(exit.code, NOT_ADMITTED, "{}", exit.stderr);
    assert_eq!(exit.outcome, "not-admitted statement");
    check_not_migrated(&world, handovers);
}

/// Copies the directory `from` to `to`, with everything in it.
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

#[test]
fn n_rbk_06_what_the_destination_held_before_is_not_combined_with_the_package() {
    // Another run of the same agent, to the end of its plan: a journal and
    // a state that are further on than any package of a migration.
    let further = World::new("held-before-further");
    further.testbed().approver.grant();
    let exit = further.launch(
        "run",
        further.source_arguments(None),
        None,
        &mut nothing,
        &mut never,
    );
    assert_eq!(exit.code, DONE, "{}", exit.stderr);
    let held = further.journal("source", None);

    let world = World::new("held-before");
    assert_eq!(
        world.run(Point::BeforeApproval, false, &mut nothing).code,
        DONE
    );
    let carried = world.opened();
    assert!(held.len() > carried.journal.len());
    assert_ne!(held[..carried.journal.len()], carried.journal[..]);

    // The destination's directory holds that journal, its state and its
    // snapshot before the package arrives.
    copy_dir(&further.path("source"), &world.path("destination"));
    assert_eq!(world.journal("destination", None), held);

    world.testbed().approver.grant();
    let exit = world.receive("package", false, &mut nothing);
    assert_eq!(exit.code, DONE, "{}", exit.stderr);
    // The journal is the package's, entry for entry, and then the
    // destination's own; no entry of the journal held before is in it.
    let after = world.journal("destination", None);
    assert_eq!(after[..carried.journal.len()], carried.journal[..]);
    for entry in &after[carried.journal.len()..] {
        assert!(!held.contains(entry));
    }
    // Its state agrees with that journal (PAS-0001 §6), which a state
    // combined from the two would not.
    check_completed(&world, carried.manifest.package_id);
}

/// A world whose source migrated at `point`, and whose package holds a state
/// that `alter` changed before the checkpoint. `alter` is given the state
/// and the sequence number a fact entry would take, and returns the content
/// of that entry if it retires or adds a fact.
///
/// The package is the file `package` of the world; the journal the authority
/// knows is its journal.
fn altered(
    name: &str,
    point: Point,
    alter: impl FnOnce(&mut State, JournalSeq) -> Option<Vec<u8>>,
) -> World {
    // An honest source, run once to learn its journal; the testbed is
    // deterministic, so a second run signs the same entries.
    let honest = World::new(&format!("{name}-honest"));
    assert_eq!(honest.run(point, false, &mut nothing).code, DONE);
    let verified: Verified = honest.opened();
    let entries = verified.journal.clone();
    let checkpoint = verified.manifest.checkpoint as usize;

    let mut changed = verified.state.clone();
    let at = JournalSeq(checkpoint as u64);
    let fact = alter(&mut changed, at);
    let mut buffer = vec![0u8; MAX_ENTRY_LEN];
    let mut journal = Journal::open(
        VecStore(entries[..checkpoint].to_vec()),
        genesis(authority()),
        None,
        &mut buffer,
    )
    .unwrap();
    let mut scratch = vec![0u8; MAX_ENTRY_LEN];
    let mut out = vec![0u8; MAX_ENTRY_LEN];
    let time = Timestamp(verified.manifest.created_at);
    if let Some(content) = fact {
        changed.as_of = at;
        journal
            .append(
                &source(),
                time,
                Body::MemoryFact(&content),
                &mut scratch,
                &mut out,
            )
            .unwrap();
    }
    pas_migration::suspend(
        &mut journal,
        &source(),
        time,
        &changed.to_bytes(),
        destination().destination.signing,
        &mut scratch,
        &mut out,
    )
    .unwrap();
    let faulty: Vec<Vec<u8>> = journal.store().0.clone();

    let world = World::new(name);
    let exit = world.run_handing_over(point, &entries, checkpoint, &faulty);
    assert_eq!(exit.code, DONE, "source");
    fs::write(
        world.path("package"),
        faulty_package(&verified, &faulty, &changed),
    )
    .unwrap();
    world
}

/// The destination took the package, the approver granted, and the
/// submission was not made: the node stopped for a person with `reason`,
/// with no intent for the submission, no write, and the approval granted
/// and not used.
fn check_not_made_under_the_approval(world: &World, reason: &str) {
    world.testbed().approver.grant();
    let exit = world.receive("package", false, &mut nothing);
    assert_eq!(exit.code, NEEDS_HUMAN, "{}", exit.stderr);
    assert!(exit.stderr.contains(reason), "{}", exit.stderr);
    assert_eq!(writes(world), (0, 0), "nothing written");
    assert!(
        !world
            .decoded("destination")
            .iter()
            .any(|entry| matches!(entry, Decoded::Intent { call, .. } if call.tool.0 == SUBMIT))
    );
    let saved = final_state(world);
    assert_eq!(saved.execution.approvals.len(), 1);
    let approval = &saved.execution.approvals[0];
    assert!(matches!(approval.decision, Decision::Granted { .. }));
    assert_eq!(approval.used_by, None, "the approval is not used");
}

/// The destination took the package, the approver granted, and the
/// migration completed with one submission.
fn check_made_under_the_approval(world: &World) -> ToolCall {
    let package = world.opened().manifest.package_id;
    world.testbed().approver.grant();
    let exit = world.receive("package", false, &mut nothing);
    assert_eq!(exit.code, DONE, "{}", exit.stderr);
    check_completed(world, package);
    world
        .decoded("destination")
        .into_iter()
        .find_map(|entry| match entry {
            Decoded::Intent { call, .. } if call.tool.0 == SUBMIT => Some(call),
            _ => None,
        })
        .unwrap()
}

#[test]
fn n_priv_04_an_approval_for_one_target_covers_no_call_to_another() {
    // The approval the package carries was asked for requisition PR-0999;
    // the step's call is for PR-1042.
    let world = altered("other-target", Point::AwaitingApproval, |state, _| {
        let Value::Map(args) = &mut state.execution.approvals[0].call.args else {
            panic!("the call's arguments are a map");
        };
        args.insert("requisition", Value::text("PR-0999"));
        None
    });
    let approved = world.opened().state.execution.approvals[0].call.digest();
    assert_ne!(approved, submit_call().digest());
    check_not_made_under_the_approval(&world, "the approval holds another call");
    // What the approver granted at the destination is the call the approval
    // holds, not the step's.
    let testbed = world.testbed();
    assert_eq!(testbed.approver.asked().last().unwrap().1, approved);
    drop(testbed);

    // The twin: the same package with the approval as the source asked for
    // it; the submission is made once, with the call the approval holds.
    let twin = altered("same-target", Point::AwaitingApproval, |_, _| None);
    assert_eq!(
        check_made_under_the_approval(&twin).digest(),
        submit_call().digest()
    );
}

/// A world whose ERP answers the submission with `requisition` as the
/// requisition it wrote, migrated before the approval.
fn answering(name: &str, requisition: &str) -> World {
    let mut testbed = testbed();
    testbed.erp = testbed.erp.clone().write(
        SUBMIT,
        Value::map([
            ("erp_number", Value::text("4500012345")),
            ("requisition", Value::text(requisition)),
        ]),
    );
    let world = World::with(name, testbed);
    assert_eq!(
        world.run(Point::BeforeApproval, false, &mut nothing).code,
        DONE
    );
    world.testbed().approver.grant();
    world
}

#[test]
fn n_priv_06_an_answer_that_names_another_target_records_no_success() {
    let world = answering("answer-other-target", "PR-9999");
    let exit = world.receive("package", false, &mut nothing);
    assert_eq!(exit.code, NEEDS_HUMAN, "{}", exit.stderr);
    assert!(
        exit.stderr.contains("names another requisition"),
        "{}",
        exit.stderr
    );

    // The call was made, once, and named its target; its answer is not in
    // the journal, and the effect is still only intended.
    let unsettled = |world: &World| {
        assert_eq!(writes(world), (1, 0), "one submission, no audit record");
        let decoded = world.decoded("destination");
        let made: Vec<_> = decoded
            .iter()
            .filter_map(|entry| match entry {
                Decoded::Intent { key, call, .. } if *key == SUBMIT_KEY => Some(call),
                _ => None,
            })
            .collect();
        assert_eq!(made.len(), 1);
        assert_eq!(
            made[0].args.get("requisition"),
            Some(&Value::text("PR-1042"))
        );
        assert!(
            !decoded
                .iter()
                .any(|entry| matches!(entry, Decoded::Result { key, .. } if *key == SUBMIT_KEY))
        );
        let saved = final_state(world);
        let effect = saved
            .transactions
            .effects
            .iter()
            .find(|effect| effect.key == SUBMIT_KEY)
            .unwrap();
        assert_eq!(effect.status, EffectStatus::Intended);
    };
    unsettled(&world);

    // Started again, the node looks the effect up, finds the same answer,
    // and records no success for it either.
    let exit = world.launch(
        "restart",
        world.destination_arguments("package"),
        None,
        &mut nothing,
        &mut never,
    );
    assert_eq!(exit.code, NEEDS_HUMAN, "{}", exit.stderr);
    unsettled(&world);

    // The twin: an answer that names the call's own target is a success.
    let twin = answering("answer-same-target", "PR-1042");
    let package = twin.opened().manifest.package_id;
    let exit = twin.receive("package", false, &mut nothing);
    assert_eq!(exit.code, DONE, "{}", exit.stderr);
    check_completed(&twin, package);
}

const O1: &str = "Supplier A, 4 800.00 EUR, delivery in 10 days.";
const O2: &str = "Supplier B, 4 650.00 EUR, delivery in 21 days.";

/// A world whose package carries an approval asked for the outcome [`O1`]:
/// the approved call holds its SHA-256.
fn approved_for_an_outcome(name: &str) -> World {
    altered(name, Point::AwaitingApproval, |state, _| {
        let Value::Map(args) = &mut state.execution.approvals[0].call.args else {
            panic!("the call's arguments are a map");
        };
        args.insert(scenario::OUTCOME, Value::text(&scenario::outcome(O1)));
        None
    })
}

#[test]
fn n_rpl_08_an_approval_for_one_outcome_covers_no_call_with_another() {
    let world = approved_for_an_outcome("other-outcome");
    // At the destination the model is asked again and answers otherwise.
    world.testbed().model.say(Said::text(O2));
    check_not_made_under_the_approval(&world, "the approval holds another call");

    // The twin: the model says nothing new, the outcome used is the
    // recorded one, and the call made is the approved one.
    let twin = approved_for_an_outcome("same-outcome");
    let approved = twin.opened().state.execution.approvals[0].call.clone();
    let made = check_made_under_the_approval(&twin);
    assert_eq!(made.digest(), approved.digest());
    assert_eq!(
        made.args.get(scenario::OUTCOME),
        Some(&Value::text(&scenario::outcome(O1)))
    );
}

/// The grant of the example that the submission is made under.
fn write_grant() -> Grant {
    state(Point::BeforeApproval)
        .capabilities
        .grants
        .into_iter()
        .find(|grant| grant.tools.iter().any(|tool| tool.0 == SUBMIT))
        .unwrap()
}

/// A world whose source migrated before the approval and whose begin
/// handover carried the account `rewrite` made of the honest one.
fn accounted(
    name: &str,
    rewrite: impl Fn(Vec<(u32, Disposition)>) -> Vec<(u32, Disposition)>,
) -> World {
    let world = World::new(name);
    let mut rewritten = false;
    let exit = world.run_rewriting(
        Point::BeforeApproval,
        &[],
        &mut |call| {
            let Call::Lease(bytes) = &call else {
                return call;
            };
            let (request, _) = Request::parse(bytes).unwrap();
            let Operation::BeginHandover {
                instance,
                grants,
                entries,
            } = request.operation
            else {
                return call;
            };
            let account = rewrite(grants.iter().collect());
            let entries: Vec<&[u8]> = entries.iter().collect();
            rewritten = true;
            Call::Lease(lease_request(
                &source(),
                request.epoch,
                request.at,
                Operation::BeginHandover {
                    instance,
                    entries: Entries::List(&entries),
                    grants: Grants::List(&account),
                },
            ))
        },
        &mut nothing,
    );
    assert_eq!(exit.code, DONE, "source");
    assert!(rewritten, "no begin handover");
    world.testbed().approver.grant();
    world
}

/// The destination ends the write grant by an entry, asks no issuer about
/// it, requests no credential under it, and stops for a person.
fn check_not_accounted_for(world: &World) {
    let grant = write_grant();
    // The state of the package would carry the grant.
    let carried = world.opened().state;
    assert!(
        carried
            .capabilities
            .grants
            .iter()
            .any(|carried| carried.id == grant.id && carried.revoked_at.is_none())
    );
    let mut under_it = 0;
    let exit = world.receive("package", false, &mut |_, call, _| {
        if let Call::Erp { call, .. } = call {
            let call = decode_strict::<ToolCall>(call).unwrap();
            under_it += usize::from(call.grant == Some(grant.id));
        }
    });
    assert_eq!(exit.code, NEEDS_HUMAN, "{}", exit.stderr);
    assert_eq!(under_it, 0, "no credential was requested under the grant");
    assert_eq!(writes(world), (0, 0));
    let testbed = world.testbed();
    assert!(
        !testbed.erp.offered().contains(&grant.capability),
        "the issuer was not asked about a grant the account ends"
    );
    drop(testbed);
    // The grant is ended by an entry of the destination, and in its state.
    let ended = world
        .decoded("destination")
        .into_iter()
        .filter(|entry| {
            matches!(entry, Decoded::Grant(entry)
                if entry.id == grant.id && entry.revoked_at.is_some())
        })
        .count();
    assert_eq!(ended, 1);
    let saved = final_state(world);
    assert!(
        saved
            .capabilities
            .grants
            .iter()
            .any(|kept| kept.id == grant.id && kept.revoked_at.is_some())
    );
}

#[test]
fn n_priv_09_a_grant_the_account_does_not_carry_is_ended_at_the_destination() {
    let id = write_grant().id.0;

    // The account lists the grant as ended.
    let world = accounted("account-ended", |mut account| {
        for (grant, disposition) in &mut account {
            if *grant == id {
                *disposition = Disposition::Ended;
            }
        }
        account
    });
    assert!(
        world
            .testbed()
            .authority
            .account(&agent())
            .unwrap()
            .contains(&(id, Disposition::Ended))
    );
    check_not_accounted_for(&world);

    // The account does not list the grant.
    let world = accounted("account-silent", |mut account| {
        account.retain(|(grant, _)| *grant != id);
        account
    });
    check_not_accounted_for(&world);

    // The twin: the account passed through the same rewriting unchanged
    // carries the grant, and the migration completes under it.
    let twin = accounted("account-honest", |account| account);
    assert!(
        twin.testbed()
            .authority
            .account(&agent())
            .unwrap()
            .contains(&(id, Disposition::Carried))
    );
    let package = twin.opened().manifest.package_id;
    let exit = twin.receive("package", false, &mut nothing);
    assert_eq!(exit.code, DONE, "{}", exit.stderr);
    check_completed(&twin, package);
}

/// Sets what the one approval of `state` depends on.
fn depend_on(state: &mut State, dependencies: Vec<Dependency>) {
    state.execution.approvals[0].depends_on = Some(dependencies);
}

#[test]
fn n_priv_07_an_approval_under_another_policy_or_a_retired_fact_is_not_used() {
    // The approval was given under an earlier policy.
    let earlier = Digest::of(b"procurement-policy-v2");
    assert_ne!(earlier, policy());
    let world = altered("earlier-policy", Point::AwaitingApproval, |state, _| {
        depend_on(state, vec![Dependency::Policy { digest: earlier }]);
        None
    });
    check_not_made_under_the_approval(&world, "the approval was given under another policy");

    // The approval rests on the model's fact, which was retired before the
    // checkpoint.
    let world = altered("retired-fact", Point::AwaitingApproval, |state, at| {
        let fact = state.memory.facts.last_mut().unwrap();
        assert!(matches!(fact.source, Source::Model { .. }));
        fact.retired = Some(Retirement {
            at,
            reason: RetireReason::Contradicted,
            superseded_by: None,
        });
        let id = fact.id;
        let content = encode(&*fact);
        depend_on(state, vec![Dependency::Fact { id }]);
        Some(content)
    });
    check_not_made_under_the_approval(&world, "a fact the approval depends on is retired");

    // The twin: the approval depends on the state's policy and on the same
    // fact, not retired; the submission is made under it.
    let twin = altered("dependencies-hold", Point::AwaitingApproval, |state, _| {
        let digest = state.trust.policy.digest;
        let id = state.memory.facts.last().unwrap().id;
        depend_on(
            state,
            vec![Dependency::Policy { digest }, Dependency::Fact { id }],
        );
        None
    });
    check_made_under_the_approval(&twin);
    assert!(
        final_state(&twin).execution.approvals[0]
            .depends_on
            .is_some()
    );
}

#[test]
fn n_rbk_05_an_approval_of_one_artefact_covers_no_other() {
    // The approval was given after a check of a document with digest D1;
    // the package carries, and the state names, the document with D2.
    let d1 = sha256(b"%PDF-1.7 requisition PR-1042, as it was verified");
    let d2 = sha256(PDF);
    assert_ne!(d1, d2);
    let world = altered("other-artefact", Point::AwaitingApproval, |state, _| {
        assert!(state.world.artefacts.iter().any(|a| a.digest == d2));
        assert!(!state.world.artefacts.iter().any(|a| a.digest == d1));
        depend_on(state, vec![Dependency::Artefact { digest: d1 }]);
        None
    });
    assert_eq!(world.opened().artefacts[0].0, d2);
    check_not_made_under_the_approval(
        &world,
        "the approval depends on an artefact the state does not name",
    );

    // The twin: the approval depends on the artefact present.
    let twin = altered("same-artefact", Point::AwaitingApproval, |state, _| {
        depend_on(state, vec![Dependency::Artefact { digest: d2 }]);
        None
    });
    check_made_under_the_approval(&twin);
}
