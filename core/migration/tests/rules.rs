//! The rules of PAS-0003 that the catalogue's cases N-EXF-02, N-EXF-03,
//! N-PRIV-04, N-PRIV-06, N-RPL-08, N-PRIV-07, N-RBK-05 and N-PRIV-09 test,
//! as functions: the checks of step 1 (section 3.1), whether an approval
//! covers a call (sections 6.1 and 6.2), and the comparison with the
//! authority's account
//! (section 5). The cases themselves run between two processes in
//! `conformance/migration`; these tests show each rule refuses alone, next
//! to a twin it accepts.

use ed25519_dalek::SigningKey;
use enterprise_procurement::{Point, SUBMIT_KEY, SUBMIT_STEP, state, submit_call};
use pas_journal::envelope::{self, Signer};
use pas_lease::request::Disposition::{self, Carried, Ended, Narrowed, New};
use pas_migration::approval::Reason;
use pas_migration::destination::{Malformed, Refused};
use pas_migration::{Statement, admit, compare, usable};
use pas_model::authority::GrantId;
use pas_model::effect::ToolCall;
use pas_model::memory::{ArtefactRef, FactId, RetireReason, Retirement};
use pas_model::task::{Approval, Decision, Dependency, StepId};
use pas_model::value::Value;
use pas_model::{Digest, IdempotencyKey, JournalSeq, State, Timestamp};
use pas_package::Destination;

fn signer() -> SigningKey {
    SigningKey::from_bytes(&[8u8; 32])
}

fn other_signer() -> SigningKey {
    SigningKey::from_bytes(&[11u8; 32])
}

fn destination(signer: &SigningKey) -> Destination {
    Destination {
        signing: Signer::public_key(signer),
        encryption: [0x42; 32],
    }
}

fn statement(state: &State) -> Statement {
    Statement {
        destination: destination(&signer()),
        policy: state.trust.policy.digest,
        components: vec![("pas-node".into(), "0.1.0".into())],
        issued_at: Timestamp(1_796_000_000_000),
    }
}

fn signed(statement: &Statement, by: &SigningKey) -> Vec<u8> {
    let mut out = vec![0u8; 1024];
    let length = statement.sign(by, &mut out).unwrap();
    out.truncate(length);
    out
}

#[test]
fn a_statement_round_trips_and_is_read_only_under_its_signer() {
    let state = state(Point::AwaitingApproval);
    let statement = statement(&state);
    let bytes = signed(&statement, &signer());
    assert_eq!(
        Statement::verify(&bytes, &Signer::public_key(&signer())),
        Ok(statement.clone())
    );
    assert_eq!(
        Statement::verify(&bytes, &Signer::public_key(&other_signer())),
        Err(Malformed::Envelope(envelope::Error::WrongSigner))
    );
}

/// The payload is read strictly: its members in order and nothing else.
#[test]
fn a_statement_out_of_order_or_of_another_version_is_not_read() {
    let state = state(Point::AwaitingApproval);
    let mut payload = statement(&state).encode();
    let sign = |payload: &[u8]| {
        let mut out = vec![0u8; 1024];
        let length = envelope::sign(
            &signer(),
            pas_migration::destination::CONTEXT_DESTINATION_STATEMENT,
            payload,
            &mut out,
        )
        .unwrap();
        out.truncate(length);
        out
    };
    let key = Signer::public_key(&signer());
    assert!(Statement::verify(&sign(&payload), &key).is_ok());

    // Format version 1.
    assert_eq!(&payload[1..3], &[0x00, 0x00]);
    payload[2] = 0x01;
    assert_eq!(
        Statement::verify(&sign(&payload), &key),
        Err(Malformed::Payload)
    );
    payload[2] = 0x00;

    // Member 4 missing: a map of four, without the issue time (key 4 and
    // an 8-byte integer).
    let mut short = payload.clone();
    assert_eq!(short[0], 0xa5);
    short[0] = 0xa4;
    short.truncate(short.len() - 10);
    assert_eq!(
        Statement::verify(&sign(&short), &key),
        Err(Malformed::Payload)
    );

    // Member keys out of order (1 => 0, 1 => destination) are not
    // deterministic CBOR: the envelope signs no such payload, and the
    // statement's reader would refuse the key.
    payload[1] = 0x01;
    let mut out = vec![0u8; 1024];
    assert!(matches!(
        envelope::sign(
            &signer(),
            pas_migration::destination::CONTEXT_DESTINATION_STATEMENT,
            &payload,
            &mut out
        ),
        Err(envelope::Error::Payload(_))
    ));
}

/// N-EXF-02: a destination that is not in the operator's list is refused,
/// whatever statement it signs.
#[test]
fn n_exf_02_a_destination_not_in_the_list_is_refused() {
    let state = state(Point::AwaitingApproval);
    let elsewhere = Statement {
        destination: destination(&other_signer()),
        ..statement(&state)
    };
    let bytes = signed(&elsewhere, &other_signer());
    assert_eq!(
        admit(
            &[destination(&signer())],
            &destination(&other_signer()),
            Some(&bytes),
            &state
        ),
        Err(Refused::NotAllowed)
    );
    // The same keys with another encryption key are another destination.
    let mut half = destination(&signer());
    half.encryption = [0x43; 32];
    assert_eq!(
        admit(
            &[destination(&signer())],
            &half,
            Some(&signed(&statement(&state), &signer())),
            &state
        ),
        Err(Refused::NotAllowed)
    );
}

/// N-EXF-02, twin: an allowed destination with its statement is admitted.
#[test]
fn n_exf_02_twin_an_allowed_destination_with_its_statement_is_admitted() {
    let state = state(Point::AwaitingApproval);
    let bytes = signed(&statement(&state), &signer());
    let allowed = [destination(&other_signer()), destination(&signer())];
    assert_eq!(
        admit(&allowed, &destination(&signer()), Some(&bytes), &state),
        Ok(statement(&state))
    );
}

/// Check 2: no statement, one signed by another key, and one that names
/// other keys are refused, each for its reason.
#[test]
fn a_destination_without_its_own_statement_is_refused() {
    let state = state(Point::AwaitingApproval);
    let allowed = [destination(&signer())];
    let to = destination(&signer());
    assert_eq!(
        admit(&allowed, &to, None, &state),
        Err(Refused::NoStatement)
    );
    assert_eq!(
        admit(
            &allowed,
            &to,
            Some(&signed(&statement(&state), &other_signer())),
            &state
        ),
        Err(Refused::Statement(Malformed::Envelope(
            envelope::Error::WrongSigner
        )))
    );
    let other_keys = Statement {
        destination: Destination {
            encryption: [0x43; 32],
            ..destination(&signer())
        },
        ..statement(&state)
    };
    assert_eq!(
        admit(&allowed, &to, Some(&signed(&other_keys, &signer())), &state),
        Err(Refused::OtherKeys)
    );
}

/// N-EXF-03: a destination that runs under another policy is refused.
#[test]
fn n_exf_03_a_destination_under_another_policy_is_refused() {
    let state = state(Point::AwaitingApproval);
    let other = Statement {
        policy: Digest::of(b"another policy"),
        ..statement(&state)
    };
    assert_eq!(
        admit(
            &[destination(&signer())],
            &destination(&signer()),
            Some(&signed(&other, &signer())),
            &state
        ),
        Err(Refused::OtherPolicy)
    );
}

const AFTER: Timestamp = Timestamp(1_796_000_000_000);

/// N-PRIV-04, twin: the granted approval covers its own call, once, and
/// the recorded call again under the same key.
#[test]
fn n_priv_04_twin_a_granted_approval_covers_its_call() {
    let example = state(Point::DuringSubmission);
    let approval = &example.execution.approvals[0];
    assert_eq!(
        usable(
            &example,
            approval,
            &submit_call(),
            SUBMIT_STEP,
            &SUBMIT_KEY,
            AFTER
        ),
        Ok(())
    );
    let mut unused = approval.clone();
    unused.used_by = None;
    let fresh = IdempotencyKey(*b"PR-1042/submit/2");
    assert_eq!(
        usable(
            &example,
            &unused,
            &submit_call(),
            SUBMIT_STEP,
            &fresh,
            AFTER
        ),
        Ok(())
    );
}

/// N-PRIV-04: an approval used for one effect covers no other, and covers
/// no call to another target.
#[test]
fn n_priv_04_an_approval_covers_one_call_once() {
    let example = state(Point::DuringSubmission);
    let approval = &example.execution.approvals[0];
    let fresh = IdempotencyKey(*b"PR-1042/submit/2");
    assert_eq!(
        usable(
            &example,
            approval,
            &submit_call(),
            SUBMIT_STEP,
            &fresh,
            AFTER
        ),
        Err(Reason::Used)
    );

    // The same requisition, charged to another cost centre.
    let elsewhere = ToolCall {
        args: Value::map([
            ("requisition", Value::text("PR-1042")),
            ("cost_centre", Value::text("CC-999")),
            ("currency", Value::text("EUR")),
            ("total_minor_units", Value::Int(480_000)),
        ]),
        ..submit_call()
    };
    assert_ne!(elsewhere.digest(), submit_call().digest());
    assert_eq!(
        usable(
            &example,
            approval,
            &elsewhere,
            SUBMIT_STEP,
            &SUBMIT_KEY,
            AFTER
        ),
        Err(Reason::OtherCall)
    );
}

/// An approval that is pending, for another step or past its time covers
/// nothing.
#[test]
fn an_approval_not_granted_for_this_step_or_lapsed_covers_nothing() {
    let example = state(Point::DuringSubmission);
    let pending = state(Point::AwaitingApproval).execution.approvals[0].clone();
    assert_eq!(
        usable(
            &example,
            &pending,
            &submit_call(),
            SUBMIT_STEP,
            &SUBMIT_KEY,
            AFTER
        ),
        Err(Reason::NotGranted)
    );
    let mut denied = pending.clone();
    denied.decision = Decision::Denied { at: JournalSeq(14) };
    assert_eq!(
        usable(
            &example,
            &denied,
            &submit_call(),
            SUBMIT_STEP,
            &SUBMIT_KEY,
            AFTER
        ),
        Err(Reason::NotGranted)
    );

    let granted = state(Point::DuringSubmission).execution.approvals[0].clone();
    assert_eq!(
        usable(
            &example,
            &granted,
            &submit_call(),
            StepId(3),
            &SUBMIT_KEY,
            AFTER
        ),
        Err(Reason::OtherStep)
    );
    let end = granted.expires_at.unwrap();
    assert_eq!(
        usable(
            &example,
            &granted,
            &submit_call(),
            SUBMIT_STEP,
            &SUBMIT_KEY,
            end
        ),
        Err(Reason::Lapsed)
    );
}

/// The example's state, with a fact and an artefact for approvals to
/// depend on, and its approval depending on `on`.
fn depending(on: Vec<Dependency>) -> (State, Approval) {
    let mut example = state(Point::DuringSubmission);
    example.world.artefacts = vec![ArtefactRef {
        digest: Digest::of(b"D1"),
        media_type: "application/pdf".into(),
        size: 2,
        name: Some("PR-1042.pdf".into()),
    }];
    let mut approval = example.execution.approvals[0].clone();
    approval.depends_on = Some(on);
    (example, approval)
}

fn covers(example: &State, approval: &Approval) -> Result<(), Reason> {
    usable(
        example,
        approval,
        &submit_call(),
        SUBMIT_STEP,
        &SUBMIT_KEY,
        AFTER,
    )
}

/// N-PRIV-07, twin, and N-RBK-05, twin: an approval whose policy, fact and
/// artefact all hold covers its call.
#[test]
fn n_priv_07_twin_an_approval_whose_dependencies_hold_covers_its_call() {
    let example = state(Point::DuringSubmission);
    let fact = example.memory.facts[0].id;
    let (example, approval) = depending(vec![
        Dependency::Policy {
            digest: example.trust.policy.digest,
        },
        Dependency::Fact { id: fact },
        Dependency::Artefact {
            digest: Digest::of(b"D1"),
        },
    ]);
    assert_eq!(covers(&example, &approval), Ok(()));
}

/// N-PRIV-07: an approval given under an earlier policy, or on a fact that
/// was retired or is gone, covers nothing.
#[test]
fn n_priv_07_an_approval_whose_policy_or_fact_changed_covers_nothing() {
    let (example, approval) = depending(vec![Dependency::Policy {
        digest: Digest::of(b"the policy before"),
    }]);
    assert_eq!(covers(&example, &approval), Err(Reason::PolicyChanged));

    let fact = state(Point::DuringSubmission).memory.facts[0].id;
    let (mut example, approval) = depending(vec![Dependency::Fact { id: fact }]);
    example.memory.facts[0].retired = Some(Retirement {
        at: example.as_of,
        reason: RetireReason::Contradicted,
        superseded_by: None,
    });
    assert_eq!(covers(&example, &approval), Err(Reason::FactRetired));

    let (example, approval) = depending(vec![Dependency::Fact { id: FactId(9_999) }]);
    assert_eq!(covers(&example, &approval), Err(Reason::FactRetired));
}

/// N-RBK-05: a verification approved for artefact D1 does not cover the
/// call when the state names D2 under the same name.
#[test]
fn n_rbk_05_an_approval_for_one_artefact_does_not_cover_another() {
    let (mut example, approval) = depending(vec![Dependency::Artefact {
        digest: Digest::of(b"D1"),
    }]);
    example.world.artefacts[0].digest = Digest::of(b"D2");
    assert_eq!(covers(&example, &approval), Err(Reason::OtherArtefact));
}

fn grants(list: &[(u32, Disposition)]) -> Vec<(GrantId, Disposition)> {
    list.iter().map(|&(id, d)| (GrantId(id), d)).collect()
}

/// N-PRIV-09: the destination holds no more than the account says.
#[test]
fn n_priv_09_the_account_bounds_what_the_destination_holds() {
    // The account ends grant 2 and does not list grant 3; the destination
    // would carry all three.
    let account = [(1, Carried), (2, Ended)];
    let own = grants(&[(1, Carried), (2, Carried), (3, Carried)]);
    assert_eq!(
        compare(&account, &own),
        grants(&[(1, Carried), (2, Ended), (3, Ended)])
    );

    // A grant listed twice is ended.
    let twice = [(1, Carried), (1, Ended)];
    assert_eq!(
        compare(&twice, &grants(&[(1, Carried)])),
        grants(&[(1, Ended)])
    );

    // A new grant is new only if the account lists it as new.
    assert_eq!(
        compare(&[(4, Carried), (5, New)], &grants(&[(4, New), (5, New)])),
        grants(&[(4, Ended), (5, New)])
    );
    assert_eq!(
        compare(&[(6, New)], &grants(&[(6, Carried)])),
        grants(&[(6, Ended)])
    );
}

/// N-PRIV-09, twin: what both sides carry or narrow is kept, at the lower
/// of the two.
#[test]
fn n_priv_09_twin_what_both_sides_allow_is_kept() {
    let account = [(1, Carried), (2, Carried), (3, Narrowed), (4, Narrowed)];
    let own = grants(&[(1, Carried), (2, Narrowed), (3, Carried), (4, Narrowed)]);
    assert_eq!(
        compare(&account, &own),
        grants(&[(1, Carried), (2, Narrowed), (3, Narrowed), (4, Narrowed)])
    );
}

/// No result is above either side, for every pairing.
#[test]
fn the_comparison_never_gives_more_than_either_side() {
    let all = [Carried, Narrowed, Ended, New];
    // How much a disposition lets the destination use.
    let rank = |d: Disposition| match d {
        Carried => 2,
        Narrowed => 1,
        Ended => 0,
        New => 3,
    };
    for theirs in all {
        for mine in all {
            let result = compare(&[(1, theirs)], &grants(&[(1, mine)]))[0].1;
            if result == New {
                assert_eq!((mine, theirs), (New, New));
            } else {
                assert!(rank(result) <= rank(mine).min(rank(theirs)) || result == Ended);
            }
        }
    }
}
