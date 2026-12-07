//! States that the schema can hold and the integrity rules of PAS-0001,
//! section 5, reject. Each test names the rule that is broken.

use enterprise_procurement::{Point, SUBMIT_KEY, state, submit_call};
use pas_model::agent::PrincipalId;
use pas_model::authority::{Quantity, ToolId, Unit};
use pas_model::effect::EffectStatus;
use pas_model::memory::{FactId, Origin, RetireReason, Retirement, Source};
use pas_model::task::{Decision, StepId, StepStatus};
use pas_model::{IntegrityRule, JournalSeq, State, StateError, Value};

/// The rule a state breaks. The state is also rejected from its bytes,
/// unless the bytes cannot be produced at all.
#[track_caller]
fn broken(state: &State) -> IntegrityRule {
    let Err(StateError::Invalid(rule)) = state.check() else {
        panic!("the state was accepted");
    };
    assert!(State::from_bytes(&state.to_bytes()).is_err());
    rule
}

fn submitting() -> State {
    state(Point::DuringSubmission)
}

// --- rule 11: approval required ---------------------------------------------

#[test]
fn a_submission_whose_approval_is_pending() {
    let mut forged = submitting();
    forged.execution.approvals[0].decision = Decision::Pending;
    forged.execution.approvals[0].used_by = None;
    assert_eq!(broken(&forged), IntegrityRule::ApprovalRequired);
}

#[test]
fn a_submission_of_a_call_other_than_the_approved_one() {
    // The approver approved 4,800.00 EUR. The effect names another call.
    let mut forged = submitting();
    let mut other = submit_call();
    other.args = Value::map([("total_minor_units", Value::Int(4_800_000))]);
    forged.transactions.effects[2].call = other.digest();
    assert_eq!(broken(&forged), IntegrityRule::ApprovalRequired);
}

#[test]
fn a_submission_under_another_grant_than_the_approved_one() {
    let mut forged = submitting();
    forged.execution.approvals[0].call.grant = None;
    forged.transactions.effects[2].call = forged.execution.approvals[0].call.digest();
    assert_eq!(broken(&forged), IntegrityRule::ApprovalRequired);
}

#[test]
fn an_approval_granted_after_the_submission_was_announced() {
    let mut forged = submitting();
    forged.execution.approvals[0].decision = Decision::Granted { at: JournalSeq(15) };
    assert_eq!(broken(&forged), IntegrityRule::ApprovalRequired);
}

#[test]
fn a_second_submission_under_a_used_approval() {
    // The same approved call, announced again under another key.
    let mut replayed = submitting();
    let mut second = replayed.transactions.effects[2].clone();
    second.key.0[15] = b'2';
    second.intent_at = JournalSeq(16);
    replayed.as_of = JournalSeq(16);
    replayed.transactions.effects.push(second);
    assert_eq!(broken(&replayed), IntegrityRule::ApprovalRequired);

    // Once the first attempt is known to have failed and the approval names
    // the second one, the state is valid.
    replayed.transactions.effects[2].status = EffectStatus::Failed { at: JournalSeq(16) };
    replayed.transactions.effects[3].intent_at = JournalSeq(17);
    replayed.as_of = JournalSeq(17);
    let second_key = replayed.transactions.effects[3].key;
    replayed.execution.approvals[0].used_by = Some(second_key);
    replayed.execution.plan[3].status = StepStatus::Started { effect: second_key };
    replayed.check().unwrap();
}

#[test]
fn a_second_submission_after_the_first_was_settled_and_dropped() {
    // The first submission was confirmed and is no longer listed. The
    // approval still names it, so it does not cover a new effect.
    let mut replayed = state(Point::Completed);
    let mut first = replayed.transactions.effects.remove(2);
    replayed.check().unwrap();

    first.key.0[15] = b'2';
    first.intent_at = JournalSeq(19);
    first.status = EffectStatus::Intended;
    replayed.as_of = JournalSeq(19);
    replayed.transactions.effects.push(first);
    assert_eq!(broken(&replayed), IntegrityRule::ApprovalRequired);
}

// --- rule 10: an approval holds the call of its step --------------------------

#[test]
fn an_approval_of_a_call_to_another_tool() {
    // The approver approved an audit record. The state presents it as
    // covering the submission.
    let mut forged = submitting();
    forged.execution.approvals[0].call.tool = ToolId::new("erp.audit.append");
    forged.transactions.effects[2].call = forged.execution.approvals[0].call.digest();
    assert_eq!(broken(&forged), IntegrityRule::ApprovalCall);
}

#[test]
fn an_approval_whose_call_belongs_to_another_step() {
    let mut forged = submitting();
    forged.execution.approvals[0].call.step = Some(StepId(5));
    assert_eq!(broken(&forged), IntegrityRule::ApprovalCall);
}

#[test]
fn an_approval_whose_call_names_another_schema() {
    let mut forged = submitting();
    forged.execution.approvals[0].call.schema = pas_model::Digest([0; 32]);
    assert_eq!(broken(&forged), IntegrityRule::ApprovalCall);
}

#[test]
fn an_approval_that_is_used_before_it_is_granted() {
    let mut forged = state(Point::AwaitingApproval);
    forged.execution.approvals[0].used_by = Some(SUBMIT_KEY);
    assert_eq!(broken(&forged), IntegrityRule::ApprovalCall);
}

// --- rule 2: references -------------------------------------------------------

#[test]
fn references_that_do_not_resolve() {
    let mut forged = submitting();
    forged.execution.approvals[0].call.tool = ToolId::new("no.such.tool");
    assert_eq!(broken(&forged), IntegrityRule::References);

    let mut forged = submitting();
    forged.execution.approvals[0].call.grant = Some(pas_model::authority::GrantId(77));
    assert_eq!(broken(&forged), IntegrityRule::References);

    let mut forged = submitting();
    forged.memory.facts[0].source = Source::Principal {
        id: PrincipalId::new("user:nobody"),
    };
    assert_eq!(broken(&forged), IntegrityRule::References);

    let mut forged = submitting();
    forged.memory.facts[1].source = Source::Tool {
        tool: ToolId::new("no.such.tool"),
        result: JournalSeq(9),
    };
    assert_eq!(broken(&forged), IntegrityRule::References);

    let mut forged = submitting();
    forged.capabilities.tools[0].compensation = Some(ToolId::new("no.such.tool"));
    assert_eq!(broken(&forged), IntegrityRule::References);

    let mut forged = submitting();
    forged.memory.facts[0].retired = Some(Retirement {
        at: JournalSeq(9),
        reason: RetireReason::Superseded,
        superseded_by: Some(FactId(404)),
    });
    assert_eq!(broken(&forged), IntegrityRule::References);
}

// --- rules 1, 3, 4, 5, 6 --------------------------------------------------------

#[test]
fn a_list_out_of_order_or_with_a_repeated_key() {
    let mut forged = submitting();
    forged.capabilities.tools.swap(0, 1);
    assert_eq!(broken(&forged), IntegrityRule::Order);

    let mut forged = submitting();
    forged.transactions.effects[1].key = forged.transactions.effects[0].key;
    assert_eq!(broken(&forged), IntegrityRule::Order);
}

#[test]
fn the_dependencies_of_an_approval_out_of_order_repeated_or_empty() {
    use pas_model::task::Dependency;

    let state = submitting();
    let policy = Dependency::Policy {
        digest: state.trust.policy.digest,
    };
    let fact = Dependency::Fact {
        id: state.memory.facts[0].id,
    };
    let artefact = Dependency::Artefact {
        digest: state.world.artefacts[0].digest,
    };

    // The twin: by kind, then by digest or identifier.
    let mut kept = submitting();
    kept.execution.approvals[0].depends_on = Some(vec![policy, fact, artefact]);
    kept.check().unwrap();

    for list in [vec![fact, policy], vec![artefact, artefact], vec![]] {
        let mut forged = submitting();
        forged.execution.approvals[0].depends_on = Some(list);
        assert_eq!(broken(&forged), IntegrityRule::Order);
    }
}

#[test]
fn steps_that_come_after_each_other() {
    let mut forged = submitting();
    forged.execution.plan[0].after = vec![StepId(2)];
    assert_eq!(broken(&forged), IntegrityRule::Acyclic);
}

#[test]
fn journal_positions_out_of_order() {
    // A result before its intent.
    let mut forged = submitting();
    forged.transactions.effects[0].status = EffectStatus::Confirmed { at: JournalSeq(0) };
    assert_eq!(broken(&forged), IntegrityRule::JournalOrder);

    // A result, a completion and an approval later than the state.
    let mut forged = submitting();
    forged.transactions.effects[0].status = EffectStatus::Confirmed {
        at: JournalSeq(10_000),
    };
    assert_eq!(broken(&forged), IntegrityRule::JournalOrder);

    let mut forged = submitting();
    forged.execution.plan[0].status = StepStatus::Done {
        at: JournalSeq(9_999),
    };
    assert_eq!(broken(&forged), IntegrityRule::JournalOrder);

    let mut forged = submitting();
    forged.execution.approvals[0].decision = Decision::Granted {
        at: JournalSeq(999),
    };
    assert_eq!(broken(&forged), IntegrityRule::JournalOrder);

    // An approval that was decided before it was requested.
    let mut forged = submitting();
    forged.execution.approvals[0].requested_at = JournalSeq(14);
    assert_eq!(broken(&forged), IntegrityRule::JournalOrder);
}

#[test]
fn a_value_nested_deeper_than_the_decoder_accepts() {
    let mut deep = Value::Int(0);
    for _ in 0..12 {
        deep = Value::List(vec![deep]);
    }
    let mut forged = submitting();
    forged.world.observations[0].value = deep;
    assert_eq!(broken(&forged), IntegrityRule::ValueDepth);
}

#[test]
fn a_fact_whose_origin_disagrees_with_its_source() {
    let mut forged = submitting();
    forged.memory.facts[0].origin = Origin::Inferred;
    assert_eq!(broken(&forged), IntegrityRule::Provenance);

    let mut forged = submitting();
    forged.memory.facts[1].origin = Origin::Provided;
    assert_eq!(broken(&forged), IntegrityRule::Provenance);
}

// --- rules 7, 8, 9, 12 -----------------------------------------------------------

#[test]
fn a_grant_that_exceeds_its_parent() {
    // The read grant has no write tools, no limit and no expiry to pass on.
    let mut forged = submitting();
    forged.capabilities.grants[1].parent = Some(forged.capabilities.grants[0].id);
    assert_eq!(broken(&forged), IntegrityRule::Attenuation);

    // A child of the write grant with a higher limit.
    let mut forged = submitting();
    let mut child = forged.capabilities.grants[1].clone();
    child.id.0 = 3;
    child.parent = Some(forged.capabilities.grants[1].id);
    child.limit = Some(Quantity {
        unit: Unit::Currency { code: "EUR".into() },
        amount: 500_001,
    });
    forged.capabilities.grants.push(child);
    assert_eq!(broken(&forged), IntegrityRule::Attenuation);

    // The same child without an expiry.
    let limit = forged.capabilities.grants[1].limit.clone();
    forged.capabilities.grants[2].limit = limit;
    forged.capabilities.grants[2].expires_at = None;
    assert_eq!(broken(&forged), IntegrityRule::Attenuation);
}

#[test]
fn an_effect_without_the_authority_for_it() {
    // Under a grant that does not list the tool.
    let mut forged = submitting();
    forged.capabilities.grants[1].tools.pop();
    assert_eq!(broken(&forged), IntegrityRule::EffectAuthority);

    // Under a grant that was revoked before the intent.
    let mut forged = submitting();
    forged.capabilities.grants[1].revoked_at = Some(JournalSeq(14));
    assert_eq!(broken(&forged), IntegrityRule::EffectAuthority);

    // A write under no grant at all, approved as such.
    let mut forged = submitting();
    forged.execution.approvals[0].call.grant = None;
    forged.transactions.effects[2].grant = None;
    forged.transactions.effects[2].call = forged.execution.approvals[0].call.digest();
    assert_eq!(broken(&forged), IntegrityRule::EffectAuthority);

    // A read needs none.
    let mut reading = submitting();
    reading.transactions.effects[0].grant = None;
    reading.check().unwrap();

    // With another effect class than its tool declares.
    let mut forged = submitting();
    forged.transactions.effects[2].class = pas_model::EffectClass::PureRead;
    assert_eq!(broken(&forged), IntegrityRule::EffectAuthority);

    // On a tool that a constraint forbids.
    let mut forged = submitting();
    forged.intent.constraints[1].rule = pas_model::task::Rule::Forbidden {
        tool: ToolId::new("erp.budget.read"),
    };
    assert_eq!(broken(&forged), IntegrityRule::EffectAuthority);
}

#[test]
fn a_started_step_without_an_open_effect() {
    let mut forged = submitting();
    forged.as_of = JournalSeq(16);
    forged.transactions.effects[2].status = EffectStatus::Confirmed { at: JournalSeq(16) };
    assert_eq!(broken(&forged), IntegrityRule::StartedStep);
}

#[test]
fn consumption_beyond_an_enforced_budget() {
    let mut forged = submitting();
    forged.resources.budgets[0].consumed = 500_001;
    assert_eq!(broken(&forged), IntegrityRule::Budget);
}
