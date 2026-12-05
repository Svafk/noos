//! A purchase requisition, as PAS state.
//!
//! An agent is asked to process purchase requisition PR-1042. It reads the
//! requisition, checks that the cost centre's budget covers it, obtains the
//! approval of a finance approver, submits the requisition to the ERP system
//! and writes an audit record.
//!
//! This crate expresses the whole state of that agent with the types of
//! `pas-model`, at the three points where a migration is hardest to get
//! right. [`next_action`] shows that a runtime can decide what to do next
//! from the typed fields alone: it reads no text.
//!
//! All names, identifiers and amounts are invented.

use pas_model::agent::{
    ExecutionProfile, Identity, ModelRef, PolicyRef, Principal, PrincipalId, PrincipalKind,
    RuntimeRef, Trust,
};
use pas_model::authority::{
    Binding, Budget, BudgetId, Capabilities, CredentialRef, Grant, GrantId, Quantity, Resources,
    ToolId, ToolRef, Unit,
};
use pas_model::effect::{Effect, EffectStatus, ToolCall, Transactions};
use pas_model::memory::{
    ArtefactRef, ChunkUnit, Chunking, Corpus, Disposition, EmbeddingRecipe, Fact, FactId, FactKind,
    Handle, HandleKind, Memory, Metric, Observation, Origin, Rebuildable, Recipe, Source, World,
};
use pas_model::state::{BoundDeclaration, BoundKind};
use pas_model::task::{
    Action, Approval, ApprovalId, Constraint, ConstraintId, Decision, Execution, Goal, GoalId,
    GoalStatus, Instruction, Intent, Rule, Step, StepId, StepStatus,
};
use pas_model::{
    AgentId, Digest, EffectClass, IdempotencyKey, JournalSeq, SCHEMA_VERSION, State, Timestamp,
    Value,
};

/// The point of the scenario at which the state is captured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Point {
    /// The requisition was read and the budget checked. No approval has been
    /// asked for yet.
    BeforeApproval,
    /// The approver was asked and has not answered.
    AwaitingApproval,
    /// The approval was granted and the submission was announced in the
    /// journal. Its result is not recorded: the requisition may or may not
    /// exist in the ERP system.
    DuringSubmission,
    /// The submission was confirmed and the audit record written. The plan
    /// is finished.
    Completed,
}

impl Point {
    /// All points, in the order they occur.
    pub const ALL: [Point; 4] = [
        Point::BeforeApproval,
        Point::AwaitingApproval,
        Point::DuringSubmission,
        Point::Completed,
    ];

    /// A name for the point, usable as a file name.
    pub const fn name(self) -> &'static str {
        match self {
            Point::BeforeApproval => "before-approval",
            Point::AwaitingApproval => "awaiting-approval",
            Point::DuringSubmission => "during-submission",
            Point::Completed => "completed",
        }
    }
}

const REQUESTER: &str = "user:ada@example.org";
const APPROVER: &str = "user:finance-approver@example.org";
const OPERATOR: &str = "org:example.org/it-operations";

const TOOL_AUDIT: &str = "erp.audit.append";
const TOOL_BUDGET: &str = "erp.budget.read";
const TOOL_READ: &str = "erp.requisition.read";
const TOOL_SUBMIT: &str = "erp.requisition.submit";

/// The step that submits the requisition.
pub const SUBMIT_STEP: StepId = StepId(4);

/// The idempotency key of the submission.
pub const SUBMIT_KEY: IdempotencyKey = IdempotencyKey(*b"PR-1042/submit/1");

/// Total of the requisition, in euro cents.
const TOTAL_CENTS: i64 = 480_000;

fn schema_of(tool: &str) -> Digest {
    // Stands in for the digest of the tool's published schema.
    Digest::of(tool.as_bytes())
}

fn euro(amount: u64) -> Quantity {
    Quantity {
        unit: Unit::Currency { code: "EUR".into() },
        amount,
    }
}

fn tool(id: &str, effect: EffectClass) -> ToolRef {
    ToolRef {
        id: ToolId::new(id),
        schema: schema_of(id),
        effect,
        compensation: None,
    }
}

/// The call that submits the requisition. The approver approves exactly this
/// call, and the effect record names its digest.
pub fn submit_call() -> ToolCall {
    ToolCall {
        tool: ToolId::new(TOOL_SUBMIT),
        schema: schema_of(TOOL_SUBMIT),
        args: Value::map([
            ("requisition", Value::text("PR-1042")),
            ("cost_centre", Value::text("CC-204")),
            ("currency", Value::text("EUR")),
            ("total_minor_units", Value::Int(TOTAL_CENTS)),
        ]),
        step: Some(SUBMIT_STEP),
        grant: Some(GrantId(2)),
    }
}

fn read_effect(key: &[u8; 16], tool: &str, step: u32, intent: u64, result: u64) -> Effect {
    let call = ToolCall {
        tool: ToolId::new(tool),
        schema: schema_of(tool),
        args: Value::map([("requisition", Value::text("PR-1042"))]),
        step: Some(StepId(step)),
        grant: Some(GrantId(1)),
    };
    Effect {
        key: IdempotencyKey(*key),
        tool: ToolId::new(tool),
        class: EffectClass::PureRead,
        call: call.digest(),
        intent_at: JournalSeq(intent),
        status: EffectStatus::Confirmed {
            at: JournalSeq(result),
        },
        step: Some(StepId(step)),
        grant: Some(GrantId(1)),
        cost: None,
    }
}

fn step(id: u32, summary: &str, action: Action, status: StepStatus, after: &[u32]) -> Step {
    Step {
        id: StepId(id),
        goal: GoalId(1),
        summary: summary.into(),
        action,
        status,
        after: after.iter().map(|id| StepId(*id)).collect(),
    }
}

fn call(tool: &str) -> Action {
    Action::Call {
        tool: ToolId::new(tool),
    }
}

fn done(at: u64) -> StepStatus {
    StepStatus::Done { at: JournalSeq(at) }
}

/// The idempotency key of the audit record.
pub const AUDIT_KEY: IdempotencyKey = IdempotencyKey(*b"PR-1042/audit/01");

/// The state after the submission was confirmed and the audit record
/// written, from the state in which the submission was announced.
fn completed_state(mut state: State) -> State {
    state.as_of = JournalSeq(15);
    state.intent.goals[0].status = GoalStatus::Achieved;
    state.execution.plan[3].status = done(13);
    state.execution.plan[4].status = done(15);
    state.execution.cursor = None;
    state.transactions.effects[2].status = EffectStatus::Confirmed { at: JournalSeq(13) };
    let audit = ToolCall {
        tool: ToolId::new(TOOL_AUDIT),
        schema: schema_of(TOOL_AUDIT),
        args: Value::map([
            ("requisition", Value::text("PR-1042")),
            ("erp_number", Value::text("4500012345")),
        ]),
        step: Some(StepId(5)),
        grant: Some(GrantId(2)),
    };
    state.transactions.effects.push(Effect {
        key: AUDIT_KEY,
        tool: ToolId::new(TOOL_AUDIT),
        class: EffectClass::Idempotent,
        call: audit.digest(),
        intent_at: JournalSeq(14),
        status: EffectStatus::Confirmed { at: JournalSeq(15) },
        step: Some(StepId(5)),
        grant: Some(GrantId(2)),
        cost: None,
    });
    state.world.handles.push(Handle {
        service: "erp.example.org".into(),
        kind: HandleKind::Record,
        id: "4500012345".into(),
        result: JournalSeq(13),
        disposition: Disposition::Carried,
    });
    state.resources.budgets[0].consumed = TOTAL_CENTS as u64;
    state
}

/// The state of the agent at the given point.
///
/// The journal behind it: entries 1 to 4 set the goal, the instruction, the
/// constraints and the grants; 5 and 6 are the intent and result of reading
/// the requisition; 7 and 8 those of the budget check; 9 records a fact; 10
/// is the approval request; 11 the approval; 12 the intent to submit; 13 its
/// result; 14 and 15 the intent and result of the audit record.
pub fn state(point: Point) -> State {
    let requester = PrincipalId::new(REQUESTER);
    let approver = PrincipalId::new(APPROVER);
    let operator = PrincipalId::new(OPERATOR);

    let as_of = match point {
        Point::BeforeApproval => 9,
        Point::AwaitingApproval => 10,
        Point::DuringSubmission => 12,
        Point::Completed => 15,
    };

    let approval = |decision, used_by| Approval {
        id: ApprovalId(1),
        step: SUBMIT_STEP,
        approver: approver.clone(),
        call: submit_call(),
        requested_at: JournalSeq(10),
        decision,
        expires_at: Some(Timestamp(1_796_472_000_000)),
        used_by,
    };
    let granted = Decision::Granted { at: JournalSeq(11) };
    let approvals = match point {
        Point::BeforeApproval => vec![],
        Point::AwaitingApproval => vec![approval(Decision::Pending, None)],
        Point::DuringSubmission | Point::Completed => vec![approval(granted, Some(SUBMIT_KEY))],
    };

    let completed = point == Point::Completed;
    let submitting = point == Point::DuringSubmission;
    if completed {
        return completed_state(state(Point::DuringSubmission));
    }
    let plan = vec![
        step(1, "Read the requisition", call(TOOL_READ), done(6), &[]),
        step(
            2,
            "Check the cost centre's budget",
            call(TOOL_BUDGET),
            done(8),
            &[1],
        ),
        step(
            3,
            "Obtain the finance approver's approval",
            Action::AwaitApproval { of: SUBMIT_STEP },
            if submitting {
                done(11)
            } else {
                StepStatus::Pending
            },
            &[2],
        ),
        step(
            4,
            "Submit the requisition",
            call(TOOL_SUBMIT),
            if submitting {
                StepStatus::Started { effect: SUBMIT_KEY }
            } else {
                StepStatus::Pending
            },
            &[3],
        ),
        step(
            5,
            "Write the audit record",
            call(TOOL_AUDIT),
            StepStatus::Pending,
            &[4],
        ),
    ];

    let mut effects = vec![
        read_effect(b"PR-1042/read/001", TOOL_READ, 1, 5, 6),
        read_effect(b"PR-1042/budget/1", TOOL_BUDGET, 2, 7, 8),
    ];
    if submitting {
        effects.push(Effect {
            key: SUBMIT_KEY,
            tool: ToolId::new(TOOL_SUBMIT),
            class: EffectClass::Idempotent,
            call: submit_call().digest(),
            intent_at: JournalSeq(12),
            status: EffectStatus::Intended,
            step: Some(SUBMIT_STEP),
            grant: Some(GrantId(2)),
            cost: Some(euro(TOTAL_CENTS as u64)),
        });
    }

    let requisition_document = ArtefactRef {
        digest: Digest::of(b"PR-1042.pdf"),
        media_type: "application/pdf".into(),
        size: 48_213,
        name: Some("PR-1042.pdf".into()),
    };

    State {
        version: SCHEMA_VERSION,
        as_of: JournalSeq(as_of),
        identity: Identity {
            agent: AgentId(Digest::of(b"procurement-agent").0),
            name: "Procurement assistant".into(),
            owner: requester.clone(),
            created_at: Timestamp(1_796_300_000_000),
            forked_from: None,
        },
        intent: Intent {
            instructions: vec![Instruction {
                text: "Process purchase requisitions for the facilities team. \
                       Never submit one that the cost centre's budget does not cover."
                    .into(),
                set_by: operator.clone(),
                set_at: JournalSeq(1),
            }],
            goals: vec![Goal {
                id: GoalId(1),
                statement: "Process purchase requisition PR-1042".into(),
                status: GoalStatus::Active,
                set_by: requester.clone(),
                set_at: JournalSeq(2),
                parent: None,
            }],
            constraints: vec![
                Constraint {
                    id: ConstraintId(1),
                    rule: Rule::ApprovalRequired {
                        tool: ToolId::new(TOOL_SUBMIT),
                        approver: approver.clone(),
                    },
                    set_by: operator.clone(),
                    set_at: JournalSeq(3),
                },
                Constraint {
                    id: ConstraintId(2),
                    rule: Rule::WithinBudget {
                        budget: BudgetId(1),
                    },
                    set_by: operator.clone(),
                    set_at: JournalSeq(3),
                },
            ],
        },
        execution: Execution {
            plan,
            cursor: Some(if submitting { SUBMIT_STEP } else { StepId(3) }),
            approvals,
        },
        memory: Memory {
            facts: vec![
                Fact {
                    id: FactId(1),
                    kind: FactKind::Semantic,
                    content: "Cost centre CC-204 belongs to the facilities team.".into(),
                    origin: Origin::Provided,
                    source: Source::Principal {
                        id: requester.clone(),
                    },
                    recorded_at: JournalSeq(2),
                    valid_from: None,
                    valid_to: None,
                    retired: None,
                },
                Fact {
                    id: FactId(2),
                    kind: FactKind::Episodic,
                    content: "PR-1042 was within the available budget of CC-204 when checked."
                        .into(),
                    origin: Origin::Inferred,
                    source: Source::Model { at: JournalSeq(9) },
                    recorded_at: JournalSeq(9),
                    valid_from: Some(Timestamp(1_796_385_600_000)),
                    valid_to: None,
                    retired: None,
                },
            ],
            derived: vec![Rebuildable {
                recipe: Recipe::Embedding(EmbeddingRecipe {
                    over: Corpus::Facts,
                    model: ModelRef {
                        family: "example-embedding".into(),
                        name: "small".into(),
                        version: "2".into(),
                    },
                    dimensions: 384,
                    metric: Metric::Cosine,
                    normalized: true,
                    chunking: Chunking {
                        unit: ChunkUnit::Whole,
                        size: 0,
                        overlap: 0,
                    },
                }),
                as_of: JournalSeq(9),
            }],
        },
        world: World {
            observations: vec![
                Observation {
                    subject: "erp:cost-centre/CC-204/available".into(),
                    value: Value::map([
                        ("currency", Value::text("EUR")),
                        ("minor_units", Value::Int(1_250_000)),
                    ]),
                    observed_at: Timestamp(1_796_385_600_000),
                    result: JournalSeq(8),
                    stale_after: Some(Timestamp(1_796_472_000_000)),
                },
                Observation {
                    subject: "erp:requisition/PR-1042".into(),
                    value: Value::map([
                        ("cost_centre", Value::text("CC-204")),
                        ("currency", Value::text("EUR")),
                        ("total_minor_units", Value::Int(TOTAL_CENTS)),
                        (
                            "lines",
                            Value::List(vec![Value::map([
                                ("item", Value::text("Standing desk")),
                                ("quantity", Value::Int(8)),
                                ("unit_minor_units", Value::Int(60_000)),
                            ])]),
                        ),
                    ]),
                    observed_at: Timestamp(1_796_385_500_000),
                    result: JournalSeq(6),
                    stale_after: None,
                },
            ],
            artefacts: vec![requisition_document],
            handles: vec![Handle {
                service: "erp.example.org".into(),
                kind: HandleKind::Record,
                id: "PR-1042".into(),
                result: JournalSeq(6),
                disposition: Disposition::Carried,
            }],
        },
        capabilities: Capabilities {
            tools: vec![
                tool(TOOL_AUDIT, EffectClass::Idempotent),
                tool(TOOL_BUDGET, EffectClass::PureRead),
                tool(TOOL_READ, EffectClass::PureRead),
                tool(TOOL_SUBMIT, EffectClass::Idempotent),
            ],
            grants: vec![
                Grant {
                    id: GrantId(1),
                    capability: "erp.read".into(),
                    tools: vec![ToolId::new(TOOL_BUDGET), ToolId::new(TOOL_READ)],
                    grantor: requester.clone(),
                    granted_at: JournalSeq(4),
                    binding: Binding::Agent,
                    credential: CredentialRef {
                        issuer: "https://idp.example.org".into(),
                        handle: "delegation/7f3a".into(),
                    },
                    expires_at: None,
                    limit: None,
                    parent: None,
                    revoked_at: None,
                },
                Grant {
                    id: GrantId(2),
                    capability: "erp.requisition.write".into(),
                    tools: vec![ToolId::new(TOOL_AUDIT), ToolId::new(TOOL_SUBMIT)],
                    grantor: requester.clone(),
                    granted_at: JournalSeq(4),
                    binding: Binding::Agent,
                    credential: CredentialRef {
                        issuer: "https://idp.example.org".into(),
                        handle: "delegation/7f3b".into(),
                    },
                    expires_at: Some(Timestamp(1_796_990_400_000)),
                    limit: Some(euro(500_000)),
                    parent: None,
                    revoked_at: None,
                },
            ],
        },
        transactions: Transactions { effects },
        trust: Trust {
            principals: vec![
                Principal {
                    id: operator,
                    kind: PrincipalKind::Operator,
                    name: "IT operations".into(),
                },
                Principal {
                    id: requester,
                    kind: PrincipalKind::User,
                    name: "Ada".into(),
                },
                Principal {
                    id: approver,
                    kind: PrincipalKind::User,
                    name: "Finance approver".into(),
                },
            ],
            policy: PolicyRef {
                digest: Digest::of(b"procurement-policy-v3"),
                name: "procurement".into(),
                version: 3,
            },
            profile: ExecutionProfile {
                model: ModelRef {
                    family: "example-model".into(),
                    name: "large".into(),
                    version: "2026-10".into(),
                },
                runtime: RuntimeRef {
                    name: "pas-reference".into(),
                    version: "0.0.0".into(),
                },
            },
        },
        resources: Resources {
            budgets: vec![Budget {
                id: BudgetId(1),
                limit: euro(500_000),
                consumed: 0,
                set_by: PrincipalId::new(OPERATOR),
            }],
        },
        bound: vec![
            BoundDeclaration {
                kind: BoundKind::InferenceCache,
                origin: "example-model/large".into(),
            },
            BoundDeclaration {
                kind: BoundKind::ProviderHandle,
                origin: "example-model/large".into(),
            },
            BoundDeclaration {
                kind: BoundKind::Credential,
                origin: "https://idp.example.org".into(),
            },
        ],
    }
}

/// What a runtime that resumes the agent does next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Next {
    /// Find out what became of an effect that has no recorded result, before
    /// anything else. `retry` says whether the call may be repeated under
    /// its key if it turns out not to have happened.
    Reconcile {
        /// The effect's idempotency key.
        key: IdempotencyKey,
        /// Whether the effect's class allows a retry without a human.
        retry: bool,
    },
    /// Ask the approver to approve the call of a step.
    RequestApproval {
        /// The step whose call needs approval.
        of: StepId,
    },
    /// Wait for the approver's answer.
    Wait {
        /// The approval that is pending.
        approval: ApprovalId,
    },
    /// Make the call of a step.
    Call {
        /// The step.
        step: StepId,
    },
    /// Let the model decide, at a step that calls nothing.
    Decide {
        /// The step.
        step: StepId,
    },
    /// Stop and hand over to a person.
    Stop,
    /// The plan is finished.
    Finished,
}

/// Decides what to do next from the typed fields of the state.
///
/// This is not the reference runtime. It exists to show that the state
/// carries enough for the decision: no text field is read.
pub fn next_action(state: &State) -> Next {
    // An intent without a result comes before everything else.
    if let Some(open) = state
        .transactions
        .effects
        .iter()
        .find(|effect| effect.status.is_open())
    {
        return match open.status {
            EffectStatus::Intended => Next::Reconcile {
                key: open.key,
                retry: open.class.retryable(),
            },
            _ => Next::Stop,
        };
    }
    let Some(cursor) = state.execution.cursor else {
        return Next::Finished;
    };
    let Some(step) = state.execution.plan.iter().find(|step| step.id == cursor) else {
        return Next::Stop;
    };
    // A step's call may be made under an approval that was granted by the
    // required approver, holds a call of the step's tool, and has not been
    // used for an effect yet.
    let may_call = |target: StepId| {
        let Some(tool) = state
            .execution
            .plan
            .iter()
            .find(|step| step.id == target)
            .and_then(|step| match &step.action {
                Action::Call { tool } => Some(tool),
                _ => None,
            })
        else {
            return false;
        };
        state
            .intent
            .constraints
            .iter()
            .filter_map(|constraint| match &constraint.rule {
                Rule::ApprovalRequired { tool: t, approver } if t == tool => Some(approver),
                _ => None,
            })
            .all(|approver| {
                state.execution.approvals.iter().any(|approval| {
                    approval.step == target
                        && approval.approver == *approver
                        && approval.call.tool == *tool
                        && approval.used_by.is_none()
                        && matches!(approval.decision, Decision::Granted { .. })
                })
            })
    };
    match &step.action {
        Action::Decide => Next::Decide { step: step.id },
        Action::AwaitApproval { of } => {
            let approval = state
                .execution
                .approvals
                .iter()
                .find(|approval| approval.step == *of);
            match approval.map(|approval| (approval.id, &approval.decision)) {
                None => Next::RequestApproval { of: *of },
                Some((approval, Decision::Pending)) => Next::Wait { approval },
                Some((_, Decision::Granted { .. })) if may_call(*of) => Next::Call { step: *of },
                Some(_) => Next::Stop,
            }
        }
        Action::Call { .. } if may_call(step.id) => Next::Call { step: step.id },
        Action::Call { .. } => Next::Stop,
    }
}
