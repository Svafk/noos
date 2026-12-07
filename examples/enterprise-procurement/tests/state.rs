//! The procurement scenario as PAS state: encoding, integrity and the
//! decision a resuming runtime takes at each migration point.

use std::path::PathBuf;

use enterprise_procurement::{Next, Point, SUBMIT_KEY, SUBMIT_STEP, next_action, state};
use pas_model::State;
use pas_model::effect::EffectStatus;
use pas_model::task::{ApprovalId, Decision};

fn vector_path(point: Point) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("vectors")
        .join(format!("{}.cbor.hex", point.name()))
}

fn to_hex(bytes: &[u8]) -> String {
    let mut text = String::new();
    for line in bytes.chunks(32) {
        for byte in line {
            text.push_str(&format!("{byte:02x}"));
        }
        text.push('\n');
    }
    text
}

fn from_hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn every_point_keeps_the_integrity_rules() {
    for point in Point::ALL {
        state(point).check().unwrap();
    }
}

#[test]
fn every_point_round_trips() {
    for point in Point::ALL {
        let original = state(point);
        let bytes = original.to_bytes();
        let decoded = State::from_bytes(&bytes).unwrap();
        assert_eq!(decoded, original, "{point:?}");
        assert_eq!(decoded.to_bytes(), bytes, "{point:?}");
    }
}

/// The encoded states are kept in the repository, so that a change of the
/// encoding is visible and a second implementation has bytes to compare
/// with. Run with `PAS_WRITE_VECTORS=1` to write them again.
#[test]
fn every_point_matches_its_vector() {
    for point in Point::ALL {
        let bytes = state(point).to_bytes();
        let path = vector_path(point);
        if std::env::var_os("PAS_WRITE_VECTORS").is_some() {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, to_hex(&bytes)).unwrap();
        }
        let stored = from_hex(&std::fs::read_to_string(&path).unwrap());
        assert_eq!(stored, bytes, "{point:?}");
        State::from_bytes(&stored).unwrap();
    }
}

#[test]
fn before_approval_the_agent_asks_for_it() {
    let state = state(Point::BeforeApproval);
    assert!(state.execution.approvals.is_empty());
    assert_eq!(
        next_action(&state),
        Next::RequestApproval { of: SUBMIT_STEP }
    );
}

#[test]
fn a_pending_approval_is_waited_for_and_not_skipped() {
    let state = state(Point::AwaitingApproval);
    assert_eq!(state.execution.approvals[0].decision, Decision::Pending);
    assert_eq!(
        next_action(&state),
        Next::Wait {
            approval: ApprovalId(1)
        }
    );
}

#[test]
fn an_unfinished_submission_is_reconciled_before_anything_else() {
    let state = state(Point::DuringSubmission);
    assert_eq!(
        next_action(&state),
        Next::Reconcile {
            key: SUBMIT_KEY,
            decision: pas_migration::Decision::LookUp {
                if_absent: pas_migration::Absent::Resend
            }
        }
    );
}

#[test]
fn after_the_audit_record_the_plan_is_finished() {
    let state = state(Point::Completed);
    assert!(
        state
            .transactions
            .effects
            .iter()
            .all(|effect| matches!(effect.status, EffectStatus::Confirmed { .. }))
    );
    assert_eq!(state.resources.budgets[0].consumed, 480_000);
    assert_eq!(next_action(&state), Next::Finished);
}

#[test]
fn a_granted_approval_that_was_used_does_not_allow_another_call() {
    // The submission failed and its record was dropped from the state. The
    // approval stays marked as used, so the step is not called again without
    // a decision.
    let mut state = state(Point::DuringSubmission);
    state.transactions.effects.pop();
    state.execution.plan[3].status = pas_model::task::StepStatus::Pending;
    state.check().unwrap();
    assert_eq!(next_action(&state), Next::Stop);

    state.execution.approvals[0].used_by = None;
    assert_eq!(next_action(&state), Next::Call { step: SUBMIT_STEP });
}

#[test]
fn a_state_with_a_member_the_schema_does_not_define_is_rejected() {
    // One more member, key 12, holding a byte string: where a credential, a
    // cache or encrypted reasoning would have to go. The schema has no such
    // member, so the package cannot carry it.
    let mut bytes = state(Point::BeforeApproval).to_bytes();
    assert_eq!(bytes[0], 0xac, "a state has twelve members");
    bytes[0] = 0xad;
    bytes.extend([0x0c, 0x44, 0xde, 0xad, 0xbe, 0xef]);
    assert!(matches!(
        State::from_bytes(&bytes),
        Err(pas_model::StateError::Encoding(_))
    ));
}

#[test]
fn a_state_of_another_schema_version_is_rejected() {
    // A later version, and the one before: a version 1 state is not read as
    // a version 2 state without the member version 2 adds.
    for version in [3, 1] {
        let mut other = state(Point::BeforeApproval);
        other.version = version;
        assert!(matches!(
            State::from_bytes(&other.to_bytes()),
            Err(pas_model::StateError::UnsupportedVersion(found)) if found == version
        ));
    }
}
