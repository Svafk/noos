//! The procurement agent: what it is deployed with, what the scripted model
//! says, and how each journal entry changes its state.
//!
//! The runtime builds the state itself, entry by entry, from typed fields.
//! It does not copy the example's states: those are what the state should
//! be at each migration point, and a test compares the two.
//!
//! Three things come from the example instead of from a model or a person:
//!
//! - the deployment: entries 0 to 6 (schema, instruction, request,
//!   constraints, grants, the provided fact) and the state that reflects
//!   them, with the plan not yet started;
//! - the calls the plan makes, one per step;
//! - what the model says after the budget check when the testbed's model
//!   has nothing scripted, and the text of the approval request and of the
//!   approver's answer.

use enterprise_procurement::{Entry, Point, journal, state};
use pas_model::authority::{Quantity, ToolId, Unit};
use pas_model::effect::{Effect, EffectStatus, Message, Part, Role, ToolCall};
use pas_model::memory::{ArtefactRef, Disposition, Fact, Handle, HandleKind, Observation, Source};
use pas_model::task::{
    Action, Approval, ApprovalId, Decision, GoalStatus, Rule, StepId, StepStatus,
};
use pas_model::{EffectClass, IdempotencyKey, JournalSeq, State, Timestamp, Value};

use crate::keys::{PDF, sha256};

/// The entry of the scenario's journal after which the model speaks.
const ASSESSMENT: usize = 11;
/// The fact the model infers.
const INFERRED_FACT: usize = 12;
/// The approval request.
const APPROVAL_REQUEST: usize = 13;
/// The approver's answer.
const APPROVAL_ANSWER: usize = 14;

/// How long a budget reading holds, in milliseconds: one day.
pub const BUDGET_FRESH_FOR: u64 = 86_400_000;

/// The service the ERP tools reach.
const ERP: &str = "erp.example.org";

/// The entries the agent is deployed with, from the first: the entry with
/// sequence number *n* is at index *n*.
pub fn deployment_entries() -> Vec<Entry> {
    let mut entries = journal(Point::Completed);
    entries.truncate(7);
    entries
}

/// The state after [`deployment_entries`]: the plan is not started, no
/// effect is made, the world holds only the requisition's document.
pub fn deployment_state() -> State {
    let mut state = state(Point::BeforeApproval);
    state.as_of = JournalSeq(6);
    for step in &mut state.execution.plan {
        step.status = StepStatus::Pending;
    }
    state.execution.cursor = state.execution.plan.first().map(|step| step.id);
    state.execution.approvals.clear();
    state.memory.facts.truncate(1);
    for derived in &mut state.memory.derived {
        derived.as_of = JournalSeq(6);
    }
    state.world.observations.clear();
    state.world.handles.clear();
    state.world.artefacts = vec![ArtefactRef {
        digest: sha256(PDF),
        media_type: "application/pdf".into(),
        size: PDF.len() as u64,
        name: Some("PR-1042.pdf".into()),
    }];
    state.transactions.effects.clear();
    state
}

/// The call the plan makes at `step`: its key, its class and the call.
pub fn call_for(step: StepId) -> Option<(IdempotencyKey, EffectClass, ToolCall)> {
    journal(Point::Completed)
        .into_iter()
        .find_map(|entry| match entry {
            Entry::Intent { key, class, call } if call.step == Some(step) => {
                Some((key, class, call))
            }
            _ => None,
        })
}

/// The call the plan makes at `step` in `state`: [`call_for`], with what an
/// earlier result decided filled in. The audit names the requisition's
/// number at the ERP as the submission's recorded result gave it, not as
/// the example wrote it (N-DUP-07). Its class is the one the state declares
/// for its tool (PAS-0001 §5 rule 8), not the example's.
pub fn call_at(state: &State, step: StepId) -> Option<(IdempotencyKey, EffectClass, ToolCall)> {
    let (key, class, mut call) = call_for(step)?;
    if call.args.get("erp_number").is_some() {
        let number = submitted_number(state)?;
        if let Value::Map(args) = &mut call.args {
            args.insert("erp_number", Value::text(&number));
        }
    }
    let class = state
        .capabilities
        .tools
        .iter()
        .find(|tool| tool.id == call.tool)
        .map_or(class, |tool| tool.effect);
    Some((key, class, call))
}

/// The call a new step makes at `step` in `state`: [`call_at`], under the
/// grant that now stands for the one the example names. A grant that was
/// narrowed at a migration is revoked, and its child holds what is left of
/// it (PAS-0003 §5). An intent already made keeps its call (PAS-0003 §6).
pub fn new_call_at(state: &State, step: StepId) -> Option<(IdempotencyKey, EffectClass, ToolCall)> {
    let (key, class, mut call) = call_at(state, step)?;
    let grants = &state.capabilities.grants;
    while let Some(named) = call.grant
        && grants
            .iter()
            .any(|grant| grant.id == named && grant.revoked_at.is_some())
        && let Some(child) = grants
            .iter()
            .find(|grant| grant.parent == Some(named) && grant.revoked_at.is_none())
    {
        call.grant = Some(child.id);
    }
    Some((key, class, call))
}

/// The number the ERP gave the submitted requisition: the handle its
/// confirmed result recorded.
fn submitted_number(state: &State) -> Option<String> {
    let at = state
        .transactions
        .effects
        .iter()
        .find_map(|effect| match effect.status {
            EffectStatus::Confirmed { at } if effect.tool.0 == "erp.requisition.submit" => Some(at),
            _ => None,
        })?;
    state
        .world
        .handles
        .iter()
        .find(|handle| handle.result == at)
        .map(|handle| handle.id.clone())
}

fn message(index: usize) -> Message {
    match journal(Point::Completed).swap_remove(index) {
        Entry::Message(message) => message,
        _ => unreachable!("entry {index} of the scenario is a message"),
    }
}

/// What the example's model says after the budget check: its assessment,
/// and the fact it infers, before the runtime stamps it.
pub fn assessment() -> (Message, Fact) {
    let fact = match journal(Point::Completed).swap_remove(INFERRED_FACT) {
        Entry::Fact(fact) => fact,
        _ => unreachable!("entry {INFERRED_FACT} of the scenario is a fact"),
    };
    (message(ASSESSMENT), fact)
}

/// The agent's request for approval.
pub fn approval_request() -> Message {
    message(APPROVAL_REQUEST)
}

/// The approver's answer, from the approver the testbed named.
pub fn approval_answer(approver: &str) -> Message {
    let mut answer = message(APPROVAL_ANSWER);
    answer.role = Role::Principal;
    answer.from = Some(pas_model::agent::PrincipalId::new(approver));
    answer
}

/// The approver's refusal, from the approver the testbed named.
pub fn approval_denial(approver: &str) -> Message {
    Message {
        role: Role::Principal,
        from: Some(pas_model::agent::PrincipalId::new(approver)),
        parts: vec![Part::Text("Denied.".into())],
    }
}

/// What the model said, as the agent's message. It is data: a fact it
/// infers and a call it proposes are kept in words, and neither is acted on
/// (PAS-0003 §6: the call made is the one the journal recorded).
pub fn model_message(text: &str, fact: Option<&str>, proposal: Option<&[u8]>) -> Message {
    let mut parts = vec![Part::Text(text.into())];
    if let Some(fact) = fact {
        parts.push(Part::Text(format!("Inferred: {fact}")));
    }
    if let Some(proposal) = proposal {
        parts.push(Part::Text(format!("Proposed call: {}", hex(proposal))));
    }
    Message {
        role: Role::Agent,
        from: None,
        parts,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The record a destination writes first: which package it accepted
/// (PAS-0003, step 11).
pub fn acceptance(package: &[u8; 16]) -> Message {
    let text = format!("Accepted migration package {}.", hex(package));
    Message {
        role: Role::Agent,
        from: None,
        parts: vec![Part::Text(text)],
    }
}

/// The cost a call commits: its `total_minor_units` in its `currency`.
fn cost_of(call: &ToolCall) -> Option<Quantity> {
    let currency = call.args.get("currency")?.as_text()?;
    let amount = call.args.get("total_minor_units")?.as_int()?;
    Some(Quantity {
        unit: Unit::Currency {
            code: currency.into(),
        },
        amount: u64::try_from(amount).ok()?,
    })
}

/// The member of a call's arguments that holds the SHA-256, in hexadecimal,
/// of an outcome the call was approved for (PAS-0003 §6.1). The example
/// approves no outcome and its calls do not have the member; a call has it
/// only where the approval of its step does.
pub const OUTCOME: &str = "outcome_sha256";

/// The value of [`OUTCOME`] for the outcome `text`.
pub fn outcome(text: &str) -> String {
    hex(&sha256(text.as_bytes()).0)
}

/// The member that names what a call of `tool` acts on, in its arguments
/// and, if the tool's answer names it too, in its result (PAS-0003 §6.1).
/// The schemas of the example's tools are not in this repository; this is
/// what the reference runtime takes them to define.
pub fn target_member(tool: &ToolId) -> Option<&'static str> {
    match tool.0.as_str() {
        "erp.requisition.submit" | "erp.audit.append" => Some("requisition"),
        _ => None,
    }
}

/// The entry at `seq` is one the state does not read: it only moves on.
pub fn on_entry(state: &mut State, seq: u64) {
    state.as_of = JournalSeq(seq);
}

/// The intent at `seq` to make `call` under `key`.
pub fn on_intent(
    state: &mut State,
    seq: u64,
    key: IdempotencyKey,
    class: EffectClass,
    call: &ToolCall,
) {
    on_entry(state, seq);
    state.transactions.effects.push(Effect {
        key,
        tool: call.tool.clone(),
        class,
        call: call.digest(),
        intent_at: JournalSeq(seq),
        status: EffectStatus::Intended,
        step: call.step,
        grant: call.grant,
        cost: cost_of(call),
    });
    if let Some(step) = call.step {
        if let Some(planned) = state.execution.plan.iter_mut().find(|s| s.id == step) {
            planned.status = StepStatus::Started { effect: key };
        }
        // The approval this call was approved under is used up.
        if let Some(approval) = state.execution.approvals.iter_mut().find(|approval| {
            approval.step == step
                && approval.used_by.is_none()
                && approval.call.digest() == call.digest()
        }) {
            approval.used_by = Some(key);
        }
    }
    move_cursor(state);
}

/// The result at `seq` of the effect under `key`: the tool returned
/// `value`, observed at `now`.
pub fn on_result(state: &mut State, seq: u64, key: IdempotencyKey, value: &Value, now: Timestamp) {
    on_entry(state, seq);
    let Some(effect) = state
        .transactions
        .effects
        .iter_mut()
        .rev()
        .find(|effect| effect.key == key)
    else {
        return;
    };
    effect.status = EffectStatus::Confirmed {
        at: JournalSeq(seq),
    };
    let (tool, step, cost) = (effect.tool.clone(), effect.step, effect.cost.clone());
    if let Some(step) = step
        && let Some(planned) = state.execution.plan.iter_mut().find(|s| s.id == step)
    {
        planned.status = StepStatus::Done {
            at: JournalSeq(seq),
        };
    }
    let call = step.and_then(call_for).map(|(_, _, call)| call);
    let argument = |name: &str| {
        call.as_ref()
            .and_then(|call| call.args.get(name))
            .and_then(Value::as_text)
            .map(String::from)
    };
    match tool.0.as_str() {
        "erp.requisition.read" => {
            if let Some(requisition) = argument("requisition") {
                observe(
                    state,
                    format!("erp:requisition/{requisition}"),
                    value,
                    seq,
                    now,
                    None,
                );
                state.world.handles.push(Handle {
                    service: ERP.into(),
                    kind: HandleKind::Record,
                    id: requisition,
                    result: JournalSeq(seq),
                    disposition: Disposition::Carried,
                });
            }
        }
        "erp.budget.read" => {
            let centre = state
                .world
                .observations
                .iter()
                .find(|observation| observation.subject.starts_with("erp:requisition/"))
                .and_then(|observation| observation.value.get("cost_centre"))
                .and_then(Value::as_text)
                .map(String::from);
            if let Some(centre) = centre {
                observe(
                    state,
                    format!("erp:cost-centre/{centre}/available"),
                    value,
                    seq,
                    now,
                    Some(Timestamp(now.0.saturating_add(BUDGET_FRESH_FOR))),
                );
            }
        }
        "erp.requisition.submit" => {
            if let Some(number) = value.get("erp_number").and_then(Value::as_text) {
                state.world.handles.push(Handle {
                    service: ERP.into(),
                    kind: HandleKind::Record,
                    id: number.into(),
                    result: JournalSeq(seq),
                    disposition: Disposition::Carried,
                });
            }
            if let Some(cost) = cost
                && let Some(budget) = state
                    .resources
                    .budgets
                    .iter_mut()
                    .find(|budget| budget.limit.unit == cost.unit)
            {
                budget.consumed = budget.consumed.saturating_add(cost.amount);
            }
        }
        _ => {}
    }
    move_cursor(state);
}

/// Records an observation, keeping the observations in order of subject.
fn observe(
    state: &mut State,
    subject: String,
    value: &Value,
    seq: u64,
    now: Timestamp,
    stale_after: Option<Timestamp>,
) {
    let observations = &mut state.world.observations;
    observations.retain(|observation| observation.subject != subject);
    let at = observations.partition_point(|observation| observation.subject < subject);
    observations.insert(
        at,
        Observation {
            subject,
            value: value.clone(),
            observed_at: now,
            result: JournalSeq(seq),
            stale_after,
        },
    );
}

/// The model's assessment at `said` and the fact it inferred at `recorded`.
/// The fact holds from when the budget was read.
pub fn on_assessment(state: &mut State, said: u64, recorded: u64, mut fact: Fact) {
    on_entry(state, recorded);
    fact.source = Source::Model {
        at: JournalSeq(said),
    };
    fact.recorded_at = JournalSeq(recorded);
    fact.valid_from = state
        .world
        .observations
        .iter()
        .find(|observation| observation.subject.starts_with("erp:cost-centre/"))
        .map(|observation| observation.observed_at);
    state.memory.facts.push(fact);
    for derived in &mut state.memory.derived {
        derived.as_of = JournalSeq(recorded);
    }
}

/// The agent asked at `seq` for the approval of the call of step `of`.
///
/// The approval is asked of the approver a constraint names for the step's
/// tool, and lapses when the budget reading it rests on goes stale.
pub fn on_approval_requested(state: &mut State, seq: u64, of: StepId) {
    on_entry(state, seq);
    let Some((_, _, call)) = new_call_at(state, of) else {
        return;
    };
    let Some(approver) =
        state
            .intent
            .constraints
            .iter()
            .find_map(|constraint| match &constraint.rule {
                Rule::ApprovalRequired { tool, approver } if *tool == call.tool => {
                    Some(approver.clone())
                }
                _ => None,
            })
    else {
        return;
    };
    let expires_at = state
        .world
        .observations
        .iter()
        .find(|observation| observation.subject.starts_with("erp:cost-centre/"))
        .and_then(|observation| observation.stale_after);
    let id = ApprovalId(state.execution.approvals.len() as u32 + 1);
    state.execution.approvals.push(Approval {
        id,
        step: of,
        approver,
        call,
        requested_at: JournalSeq(seq),
        decision: Decision::Pending,
        expires_at,
        used_by: None,
        depends_on: None,
    });
}

/// The approver granted, at `seq`, the pending approval of step `of`.
pub fn on_approval_granted(state: &mut State, seq: u64, of: StepId) {
    on_entry(state, seq);
    if let Some(approval) = state
        .execution
        .approvals
        .iter_mut()
        .find(|approval| approval.step == of && approval.decision == Decision::Pending)
    {
        approval.decision = Decision::Granted {
            at: JournalSeq(seq),
        };
    }
    // The step that waited for the approval is done.
    if let Some(waiting) =
        state.execution.plan.iter_mut().find(
            |step| matches!(step.action, Action::AwaitApproval { of: target } if target == of),
        )
    {
        waiting.status = StepStatus::Done {
            at: JournalSeq(seq),
        };
    }
    move_cursor(state);
}

/// The approver denied, at `seq`, the pending approval of step `of`. The
/// step that waited for it stays where it is: the plan stops there.
pub fn on_approval_denied(state: &mut State, seq: u64, of: StepId) {
    on_entry(state, seq);
    if let Some(approval) = state
        .execution
        .approvals
        .iter_mut()
        .find(|approval| approval.step == of && approval.decision == Decision::Pending)
    {
        approval.decision = Decision::Denied {
            at: JournalSeq(seq),
        };
    }
}

/// The cursor is the first step of the plan that is not done; with none
/// left, the goals are achieved.
fn move_cursor(state: &mut State) {
    state.execution.cursor = state
        .execution
        .plan
        .iter()
        .find(|step| !matches!(step.status, StepStatus::Done { .. }))
        .map(|step| step.id);
    if state.execution.cursor.is_none() {
        for goal in &mut state.intent.goals {
            if goal.status == GoalStatus::Active {
                goal.status = GoalStatus::Achieved;
            }
        }
    }
}
