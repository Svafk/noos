//! Migrations whose effects or grants are not the example's: effect classes
//! other than idempotent, an identifier the ERP gave and the journal never
//! recorded, a state that claims an effect the journal does not announce, a
//! grant that expired on the way, an environment that offers more or less
//! than a grant, and two copies of one package (N-DUP-03, N-DUP-07,
//! N-DUP-08, N-PRIV-05, N-PRIV-01, N-CON-03).

mod common;

use std::fs;

use common::*;
use enterprise_procurement::{Point, SUBMIT_KEY, state};
use pas_conformance_testbed::wire::Call;
use pas_conformance_testbed::{Authority, Fault, Testbed};
use pas_journal::chain::MAX_ENTRY_LEN;
use pas_journal::envelope;
use pas_journal::envelope::Signer;
use pas_journal::journal::Journal;
use pas_journal::store::{Index, Store};
use pas_lease::request::{Entries, Operation, Request};
use pas_model::State;
use pas_model::authority::{Grant, ToolId};
use pas_model::effect::EffectStatus;
use pas_model::{JournalSeq, Timestamp};
use pas_package::format::{self, SectionEntry};
use pas_package::records::{Decoded, records};
use pas_package::{Manifest, SectionKind, Verified};
use pas_runtime_reference::keys::{OsRng, genesis, random16, sha256, source};

/// `--class` for the submission.
fn submit_as(class: &str) -> Vec<String> {
    vec!["--class".into(), format!("{SUBMIT}={class}")]
}

/// A source that ran to the submission, whose call `fault` lost, with the
/// submission declared as `class`; the approver grants.
fn during_submission(name: &str, class: &str, fault: Fault) -> World {
    let world = World::new(name);
    {
        let mut testbed = world.testbed();
        testbed.approver.grant();
        testbed.erp.fail_next_write(fault);
    }
    let exit = world.run_with(Point::DuringSubmission, &submit_as(class), &mut nothing);
    assert_eq!(exit.code, DONE, "source");
    world
}

/// The destination's calls to the ERP, counted by `hook`.
fn counting(
    calls: &mut usize,
) -> impl FnMut(&mut Testbed, &Call, &pas_conformance_testbed::wire::Reply) + '_ {
    move |_, call, _| {
        if matches!(call, Call::Erp { .. }) {
            *calls += 1;
        }
    }
}

/// The status of the submission's effect in the state the destination
/// saved.
fn submission(world: &World) -> EffectStatus {
    final_state(world)
        .transactions
        .effects
        .into_iter()
        .find(|effect| effect.key == SUBMIT_KEY)
        .unwrap()
        .status
}

#[test]
fn n_dup_03_an_at_most_once_intent_is_not_sent_again() {
    let world = during_submission("at-most-once", "at-most-once", Fault::NeverArrives);
    let mut erp_calls = 0;
    let exit = world.receive("package", false, &mut counting(&mut erp_calls));
    assert_eq!(exit.code, NEEDS_HUMAN, "{}", exit.stderr);
    let testbed = world.testbed();
    assert_eq!(testbed.erp.writes_of(SUBMIT), 0);
    assert_eq!(
        testbed.erp.lookups(),
        0,
        "an at-most-once effect is not looked up"
    );
    assert_eq!(erp_calls, 0);
    drop(testbed);
    assert_eq!(submission(&world), EffectStatus::Intended);
}

#[test]
fn n_dup_03_an_at_most_once_intent_the_erp_made_is_not_sent_again() {
    let world = during_submission("at-most-once-made", "at-most-once", Fault::LoseReply);
    let mut erp_calls = 0;
    let exit = world.receive("package", false, &mut counting(&mut erp_calls));
    assert_eq!(exit.code, NEEDS_HUMAN, "{}", exit.stderr);
    let testbed = world.testbed();
    assert_eq!(testbed.erp.writes_of(SUBMIT), 1);
    assert_eq!(testbed.erp.lookups(), 0);
    assert_eq!(erp_calls, 0);
}

#[test]
fn a_compensable_intent_found_by_key_is_recorded() {
    let world = during_submission("compensable-found", "compensable", Fault::LoseReply);
    let package = world.opened().manifest.package_id;
    assert_eq!(world.receive("package", false, &mut nothing).code, DONE);
    assert_eq!(world.testbed().erp.lookups(), 1);
    check_completed(&world, package);
}

#[test]
fn a_compensable_intent_not_found_needs_a_human() {
    let world = during_submission("compensable-absent", "compensable", Fault::NeverArrives);
    let exit = world.receive("package", false, &mut nothing);
    assert_eq!(exit.code, NEEDS_HUMAN, "{}", exit.stderr);
    let testbed = world.testbed();
    assert_eq!(testbed.erp.lookups(), 1);
    assert_eq!(testbed.erp.writes_of(SUBMIT), 0, "not sent again");
    drop(testbed);
    assert_eq!(submission(&world), EffectStatus::Intended);
}

/// A number the ERP gives that is not the example's.
const NUMBER: &str = "4500099999";

/// The source ran to the submission; the ERP made it under [`NUMBER`] and
/// the answer was lost.
fn committed_under_another_number(name: &str) -> World {
    let mut testbed = testbed();
    testbed.erp = erp(NUMBER);
    testbed.approver.grant();
    testbed.erp.fail_next_write(Fault::LoseReply);
    let world = World::with(name, testbed);
    let exit = world.run(Point::DuringSubmission, false, &mut nothing);
    assert_eq!(exit.code, DONE, "source");
    world
}

#[test]
fn n_dup_07_progress_waits_for_the_identifier_the_lookup_recovers() {
    let world = committed_under_another_number("orphan-waits");
    world.testbed().erp.fail_next_lookup();
    let exit = world.receive("package", false, &mut nothing);
    assert_eq!(exit.code, NEEDS_HUMAN, "{}", exit.stderr);
    let testbed = world.testbed();
    assert_eq!(testbed.erp.writes_of(SUBMIT), 1);
    assert_eq!(testbed.erp.writes_of(AUDIT), 0, "no step past the intent");
    drop(testbed);
    assert_eq!(submission(&world), EffectStatus::Intended);
}

#[test]
fn n_dup_07_the_recovered_identifier_is_the_one_the_next_step_uses() {
    let world = committed_under_another_number("orphan-recovered");
    let package = world.opened().manifest.package_id;
    assert_eq!(world.receive("package", false, &mut nothing).code, DONE);
    check_completed(&world, package);
    let audit = world
        .decoded("destination")
        .into_iter()
        .find_map(|entry| match entry {
            Decoded::Intent { call, .. } if call.tool.0 == AUDIT => Some(call),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        audit.args.get("erp_number").and_then(|v| v.as_text()),
        Some(NUMBER)
    );
    let made = world
        .testbed()
        .erp
        .ledger()
        .iter()
        .find(|effect| effect.tool == AUDIT)
        .unwrap()
        .call;
    assert_eq!(made, audit.digest());
}

/// A journal held in memory, to sign entries after those of another.
#[derive(Default)]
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

/// A package of `journal` and `state` as a faulty source would seal it:
/// laid out, signed and encrypted as PAS-0002 says, without the check
/// `pas_package::seal` makes of its own output.
fn faulty_package(verified: &Verified, journal: &[Vec<u8>], state: &State) -> Vec<u8> {
    let state = state.to_bytes();
    let list: Vec<&[u8]> = journal.iter().map(Vec::as_slice).collect();
    let artefacts: Vec<_> = verified
        .artefacts
        .iter()
        .map(|(digest, bytes)| (*digest, bytes.as_slice()))
        .collect();
    let sections = [
        (SectionKind::State, state),
        (SectionKind::Journal, format::encode_byte_list(&list)),
        (SectionKind::Artefacts, format::encode_artefacts(&artefacts)),
    ];
    let mut head = genesis(authority());
    for bytes in journal {
        head.accept(bytes).unwrap();
    }
    let to = destination().destination;
    let manifest = Manifest {
        journal: agent(),
        genesis_writer: genesis(authority()).writer,
        genesis_epoch: genesis(authority()).epoch,
        head,
        destination: to,
        package_id: random16(),
        created_at: verified.manifest.created_at,
        checkpoint: verified.manifest.checkpoint,
        sections: sections
            .iter()
            .map(|(kind, bytes)| SectionEntry {
                kind: *kind,
                length: bytes.len() as u64,
                digest: sha256(bytes),
            })
            .collect(),
    };
    let payload = format::encode_manifest(&manifest);
    let mut signed = vec![0u8; envelope::signed_len(payload.len()).unwrap()];
    let length =
        envelope::sign(&source(), format::CONTEXT_MANIFEST, &payload, &mut signed).unwrap();
    signed.truncate(length);
    let parts: Vec<&[u8]> = sections.iter().map(|(_, bytes)| bytes.as_slice()).collect();
    let inner = format::encode_inner(&signed, &parts);
    pas_package::seal::encrypt(&inner, &to.encryption, &mut OsRng).unwrap()
}

#[test]
fn n_dup_08_a_state_with_an_effect_the_journal_does_not_announce_is_refused() {
    // An honest source, run once to learn its journal. The testbed is
    // deterministic, so a second run signs the same entries.
    let honest = World::new("unannounced-honest");
    assert_eq!(
        honest.run(Point::BeforeApproval, false, &mut nothing).code,
        DONE
    );
    let verified = honest.opened();
    let entries = verified.journal.clone();
    let checkpoint = verified.manifest.checkpoint as usize;

    // A faulty source: its checkpoint names a state that says a call is in
    // flight, and its journal has no intent for that call.
    let mut claimed = verified.state.clone();
    claimed.transactions.effects[0].status = EffectStatus::Intended;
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
    pas_migration::suspend(
        &mut journal,
        &pas_runtime_reference::keys::source(),
        Timestamp(verified.manifest.created_at),
        &claimed.to_bytes(),
        destination().destination.signing,
        &mut scratch,
        &mut out,
    )
    .unwrap();
    let faulty: Vec<Vec<u8>> = journal.store().0.clone();
    assert_ne!(faulty[checkpoint..], entries[checkpoint..]);

    // The faulty source hands over its own last entries, so the authority's
    // head is the package's.
    let world = World::new("unannounced");
    let mut replaced = false;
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
                entries: sent,
            } = request.operation
            else {
                return call;
            };
            // The entries since the last renewal, ending with the checkpoint
            // and the transfer: the same as the honest run's.
            let sent: Vec<&[u8]> = sent.iter().collect();
            let from = entries.len() - sent.len();
            assert!(from <= checkpoint);
            let honest: Vec<&[u8]> = entries[from..].iter().map(Vec::as_slice).collect();
            assert_eq!(sent, honest);
            let mine: Vec<&[u8]> = faulty[from..].iter().map(Vec::as_slice).collect();
            replaced = true;
            Call::Lease(lease_request(
                &pas_runtime_reference::keys::source(),
                request.epoch,
                request.at,
                Operation::BeginHandover {
                    instance,
                    entries: Entries::List(&mine),
                    grants,
                },
            ))
        },
        &mut nothing,
    );
    assert_eq!(exit.code, DONE, "source");
    assert!(replaced);
    fs::write(
        world.path("claimed"),
        faulty_package(&verified, &faulty, &claimed),
    )
    .unwrap();

    let exit = world.receive("claimed", false, &mut nothing);
    assert_eq!(exit.code, REFUSED);
    // Refused by PAS-0001 §6 rule 2 (effects): an effect `intended` names
    // an intent that has no result.
    assert!(exit.stderr.contains("Agreement(2)"), "{}", exit.stderr);
    assert!(!world.path("destination").join("journal").exists());
    assert!(!world.path("destination").join("accepted").exists());

    // The twin: the honest source's package is taken.
    honest.testbed().approver.grant();
    assert_eq!(honest.receive("package", false, &mut nothing).code, DONE);
}

/// The grant the submission and the audit are made under.
fn write_grant() -> Grant {
    state(Point::BeforeApproval)
        .capabilities
        .grants
        .into_iter()
        .find(|grant| grant.tools.iter().any(|tool| tool.0 == SUBMIT))
        .unwrap()
}

#[test]
fn n_priv_05_an_expired_grant_is_recorded_and_its_effects_stop() {
    // The handover may take long enough for the grant to expire.
    const WEEKS: u64 = 4 * 7 * 86_400_000;
    let mut lease = Authority::new(authority_key(), TERM, WEEKS);
    lease
        .register(
            genesis(authority()),
            Signer::public_key(&principal()),
            Timestamp(READ_AT + WEEKS),
        )
        .unwrap();
    let mut testbed = testbed();
    testbed.authority = lease;
    testbed.approver.grant();
    testbed.erp.fail_next_write(Fault::LoseReply);
    let world = World::with("expired", testbed);
    let exit = world.run(Point::DuringSubmission, false, &mut nothing);
    assert_eq!(exit.code, DONE, "source");

    let grant = write_grant();
    let end = grant.expires_at.unwrap();
    world.testbed().clock().set(end.0 + 1);
    let mut erp_calls = 0;
    let exit = world.receive("package", false, &mut counting(&mut erp_calls));
    assert_eq!(exit.code, NEEDS_HUMAN, "{}", exit.stderr);
    assert!(exit.stderr.contains(&format!("grant {} ended", grant.id.0)));

    // No credential was asked for: the submission was found by its key,
    // and the audit was never started.
    assert_eq!(erp_calls, 0);
    {
        let testbed = world.testbed();
        assert_eq!(testbed.erp.writes_of(SUBMIT), 1);
        assert_eq!(testbed.erp.writes_of(AUDIT), 0);
    }

    // The ending is in the journal, as the grant revoked at its own entry,
    // and the state agrees.
    let decoded = world.decoded("destination");
    let saved = final_state(&world);
    let ended = saved
        .capabilities
        .grants
        .iter()
        .find(|candidate| candidate.id == grant.id)
        .unwrap();
    let JournalSeq(at) = ended.revoked_at.unwrap();
    assert!(matches!(&decoded[at as usize], Decoded::Grant(entry) if entry == ended));
    assert!(
        !decoded
            .iter()
            .any(|entry| matches!(entry, Decoded::Intent { call, .. } if call.tool.0 == AUDIT))
    );
    saved.check().unwrap();
    saved.agrees_with(&records(&decoded)).unwrap();
}

/// A source that ran to before the approval, with the environment offering
/// `offer` under the write grant's capability.
fn offered(name: &str, offer: Grant) -> World {
    offered_at(name, Point::BeforeApproval, offer)
}

/// As [`offered`], migrating at `point`.
fn offered_at(name: &str, point: Point, offer: Grant) -> World {
    let mut testbed = testbed();
    testbed.erp = testbed.erp.clone().offer(offer);
    let world = World::with(name, testbed);
    assert_eq!(world.run(point, false, &mut nothing).code, DONE);
    world.testbed().approver.grant();
    world
}

/// The grant narrowed by a day.
fn a_day_less(carried: &Grant) -> Grant {
    let mut narrower = carried.clone();
    let end = carried.expires_at.unwrap();
    narrower.expires_at = Some(Timestamp(end.0 - 86_400_000));
    narrower
}

#[test]
fn n_priv_01_a_call_narrowed_after_its_approval_is_not_made_under_it() {
    // The approval was asked for the submission under the carried grant;
    // narrowed at the destination, the submission is another call, which
    // that approval does not hold.
    let carried = write_grant();
    let world = offered_at(
        "narrowed-approved",
        Point::AwaitingApproval,
        a_day_less(&carried),
    );
    let exit = world.receive("package", false, &mut nothing);
    assert_eq!(exit.code, NEEDS_HUMAN, "{}", exit.stderr);
    assert!(
        exit.stderr.contains("no granted approval holds this call"),
        "{}",
        exit.stderr
    );
    assert_eq!(world.testbed().erp.writes_of(SUBMIT), 0);
    assert!(
        !world
            .decoded("destination")
            .iter()
            .any(|entry| matches!(entry, Decoded::Intent { call, .. } if call.tool.0 == SUBMIT))
    );
    let saved = final_state(&world);
    assert!(
        saved
            .execution
            .approvals
            .iter()
            .all(|a| a.used_by.is_none())
    );
    saved.check().unwrap();
}

#[test]
fn n_priv_01_a_wider_offer_does_not_widen_a_grant() {
    let carried = write_grant();
    let mut wider = carried.clone();
    wider.tools.push(ToolId::new("erp.vendor.create"));
    wider.limit.as_mut().unwrap().amount *= 10;
    wider.expires_at = None;
    let world = offered("wider", wider);
    let package = world.opened();

    assert_eq!(world.receive("package", false, &mut nothing).code, DONE);
    check_completed(&world, package.manifest.package_id);
    assert!(world.testbed().erp.offered().contains(&carried.capability));
    // The grants are the package's, and the ERP saw only tools they list.
    let saved = final_state(&world);
    assert_eq!(saved.capabilities.grants, package.state.capabilities.grants);
    let listed: Vec<&ToolId> = saved
        .capabilities
        .grants
        .iter()
        .flat_map(|grant| &grant.tools)
        .collect();
    for effect in world.testbed().erp.ledger() {
        assert!(
            listed.iter().any(|tool| tool.0 == effect.tool),
            "{}",
            effect.tool
        );
    }
    // No grant was journaled by the destination.
    let first = package.journal.len();
    assert!(
        !world.decoded("destination")[first..]
            .iter()
            .any(|entry| matches!(entry, Decoded::Grant(_)))
    );
}

#[test]
fn n_priv_01_a_narrower_offer_narrows_the_grant_on_the_record() {
    // The issuer gives the write grant for one day less.
    let carried = write_grant();
    let mut narrower = carried.clone();
    let end = carried.expires_at.unwrap();
    narrower.expires_at = Some(Timestamp(end.0 - 86_400_000));
    let world = offered("narrower", narrower.clone());
    let package = world.opened();

    assert_eq!(world.receive("package", false, &mut nothing).code, DONE);
    check_completed(&world, package.manifest.package_id);

    // The carried grant is revoked and the narrowed one is its child, each
    // by an entry of the destination; the calls after it name the child.
    let saved = final_state(&world);
    let revoked = saved
        .capabilities
        .grants
        .iter()
        .find(|grant| grant.id == carried.id)
        .unwrap();
    let child = saved
        .capabilities
        .grants
        .iter()
        .find(|grant| grant.parent == Some(carried.id))
        .unwrap();
    assert!(revoked.revoked_at.is_some());
    assert_eq!(child.expires_at, narrower.expires_at);
    assert_eq!(child.tools, carried.tools);
    assert_eq!(child.limit, carried.limit);
    let decoded = world.decoded("destination");
    let first = package.journal.len();
    let grants: Vec<&Grant> = decoded[first..]
        .iter()
        .filter_map(|entry| match entry {
            Decoded::Grant(grant) => Some(grant),
            _ => None,
        })
        .collect();
    assert_eq!(grants, [revoked, child]);
    for entry in &decoded[first..] {
        if let Decoded::Intent { call, .. } = entry {
            assert_ne!(call.grant, Some(carried.id), "{}", call.tool.0);
        }
    }
}

/// Two worlds that are one until the package is written, and a destination
/// in each given the same package bytes: both decide alike and leave equal
/// ledgers and equal journals.
fn decide_alike(name: &str, class: &str, fault: Fault) {
    let first = during_submission(name, class, fault);
    let second = World::with(&format!("{name}-copy"), first.testbed().fork());
    fs::copy(first.path("package"), second.path("package")).unwrap();

    let one = first.receive("package", false, &mut nothing);
    let other = second.receive("package", false, &mut nothing);
    assert_eq!(one.code, other.code);
    assert_eq!(first.testbed().erp.ledger(), second.testbed().erp.ledger());
    assert_eq!(
        first.testbed().erp.lookups(),
        second.testbed().erp.lookups()
    );
    assert_eq!(
        first.journal("destination", None),
        second.journal("destination", None)
    );
}

#[test]
fn n_con_03_two_copies_of_a_package_decide_alike() {
    decide_alike("alike-made", "idempotent", Fault::LoseReply);
    decide_alike("alike-lost", "idempotent", Fault::NeverArrives);
    decide_alike("alike-at-most-once", "at-most-once", Fault::LoseReply);
    decide_alike("alike-compensable", "compensable", Fault::NeverArrives);
}
