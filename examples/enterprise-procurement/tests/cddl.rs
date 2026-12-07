//! The bytes the reference types produce are checked against the CDDL of
//! the specification by a validator that shares no code with them.

use cddl_cat::validate_cbor_bytes;
use enterprise_procurement::{Point, state, submit_call};
use pas_model::codec::encode;
use pas_model::effect::{Message, Part, ResultStatus, Role, ToolResult};
use pas_model::{State, Value};

const CDDL: &str = include_str!("../../../specification/pas-0001.cddl");

#[test]
fn every_point_is_a_state_of_the_schema() {
    for point in Point::ALL {
        let bytes = state(point).to_bytes();
        validate_cbor_bytes("state", CDDL, &bytes).unwrap_or_else(|error| {
            panic!("{point:?} does not match the schema: {error:?}");
        });
    }
}

#[test]
fn the_journal_entry_contents_match_the_schema() {
    let call = encode(&submit_call());
    validate_cbor_bytes("tool-call", CDDL, &call).unwrap();

    let result = encode(&ToolResult {
        status: ResultStatus::Succeeded,
        value: Value::map([("erp_number", Value::text("4500012345"))]),
        artefacts: vec![],
    });
    validate_cbor_bytes("tool-result", CDDL, &result).unwrap();

    let message = encode(&Message {
        role: Role::Principal,
        from: Some(pas_model::agent::PrincipalId::new("user:ada@example.org")),
        parts: vec![Part::Text("Please process PR-1042.".into())],
    });
    validate_cbor_bytes("message", CDDL, &message).unwrap();
}

/// The scenario does not use every choice of the schema. This state adds the
/// ones it leaves out, so that they are encoded, decoded and validated too.
#[test]
fn the_choices_the_scenario_does_not_use_match_the_schema() {
    use pas_model::agent::{ForkOrigin, ModelRef, Principal, PrincipalId, PrincipalKind};
    use pas_model::authority::{Binding, Budget, BudgetId, Quantity, ToolId, ToolRef, Unit};
    use pas_model::effect::EffectStatus;
    use pas_model::memory::{
        ChunkUnit, Corpus, Disposition, FactId, FactKind, HandleKind, Metric, Origin, Rebuildable,
        Recipe, RetireReason, Retirement, Source, SummaryRecipe,
    };
    use pas_model::state::{BoundDeclaration, BoundKind};
    use pas_model::task::Dependency;
    use pas_model::task::{
        Action, BlockReason, Constraint, ConstraintId, Decision, GoalStatus, Rule, StepStatus,
    };
    use pas_model::{AgentId, Digest, EffectClass, JournalSeq, Timestamp};

    let mut state = state(Point::AwaitingApproval);
    let operator = PrincipalId::new("org:example.org/it-operations");

    state.identity.forked_from = Some(ForkOrigin {
        parent: AgentId([7; 32]),
        parent_seq: JournalSeq(3),
    });

    // Principals of the remaining kinds, in order of identifier.
    for (id, kind) in [
        ("agent:peer", PrincipalKind::Agent),
        ("service:erp", PrincipalKind::Service),
    ] {
        state.trust.principals.push(Principal {
            id: PrincipalId::new(id),
            kind,
            name: id.into(),
        });
    }
    state.trust.principals.sort_by(|a, b| a.id.cmp(&b.id));

    // A compensable tool, a tool that is never retried, and their rules.
    state.capabilities.tools.push(ToolRef {
        id: ToolId::new("mail.send"),
        schema: Digest::of(b"mail.send"),
        effect: EffectClass::AtMostOnce,
        compensation: None,
    });
    state.capabilities.tools.push(ToolRef {
        id: ToolId::new("erp.order.create"),
        schema: Digest::of(b"erp.order.create"),
        effect: EffectClass::Compensable,
        compensation: Some(ToolId::new("erp.audit.append")),
    });
    state.capabilities.tools.sort_by(|a, b| a.id.cmp(&b.id));
    for (id, rule) in [
        (
            3,
            Rule::Deadline {
                at: Timestamp(1_796_990_400_000),
            },
        ),
        (
            4,
            Rule::Forbidden {
                tool: ToolId::new("mail.send"),
            },
        ),
    ] {
        state.intent.constraints.push(Constraint {
            id: ConstraintId(id),
            rule,
            set_by: operator.clone(),
            set_at: JournalSeq(3),
        });
    }

    // Goals, steps and approvals in their other states.
    let mut achieved = state.intent.goals[0].clone();
    achieved.id.0 = 2;
    achieved.status = GoalStatus::Achieved;
    achieved.parent = Some(state.intent.goals[0].id);
    let mut abandoned = achieved.clone();
    abandoned.id.0 = 3;
    abandoned.status = GoalStatus::Abandoned;
    state.intent.goals.extend([achieved, abandoned]);

    let template = state.execution.plan[4].clone();
    let extra_steps = [
        (Action::Decide, StepStatus::Failed { at: JournalSeq(9) }),
        (
            Action::Decide,
            StepStatus::Blocked {
                reason: BlockReason::MissingTool,
            },
        ),
        (
            Action::Decide,
            StepStatus::Blocked {
                reason: BlockReason::MissingGrant,
            },
        ),
        (
            Action::Decide,
            StepStatus::Blocked {
                reason: BlockReason::BudgetExhausted,
            },
        ),
        (
            Action::Decide,
            StepStatus::Blocked {
                reason: BlockReason::NeedsHuman,
            },
        ),
    ];
    for (offset, (action, status)) in extra_steps.into_iter().enumerate() {
        let mut step = template.clone();
        step.id.0 = 6 + offset as u32;
        step.action = action;
        step.status = status;
        state.execution.plan.push(step);
    }
    let mut denied = state.execution.approvals[0].clone();
    denied.id.0 = 2;
    denied.requested_at = JournalSeq(12);
    denied.decision = Decision::Denied { at: JournalSeq(13) };
    denied.expires_at = None;
    state.execution.approvals.push(denied);

    // Effects in their other states. They are on read tools, which need no
    // approval.
    let template = state.transactions.effects[1].clone();
    for (offset, status) in [
        EffectStatus::Failed { at: JournalSeq(13) },
        EffectStatus::Compensated { at: JournalSeq(13) },
        EffectStatus::NeedsHuman,
    ]
    .into_iter()
    .enumerate()
    {
        let mut effect = template.clone();
        effect.key.0[15] = b'a' + offset as u8;
        effect.intent_at = JournalSeq(10 + offset as u64);
        effect.status = status;
        state.transactions.effects.push(effect);
    }

    // Facts of the remaining kinds, origins and sources; one retired.
    let template = state.memory.facts[0].clone();
    let sources = [
        Source::Tool {
            tool: ToolId::new("erp.budget.read"),
            result: JournalSeq(10),
        },
        Source::Import {
            from: AgentId([7; 32]),
            package: Digest::of(b"package"),
        },
    ];
    for (offset, source) in sources.into_iter().enumerate() {
        let mut fact = template.clone();
        fact.id = FactId(3 + offset as u64);
        fact.kind = FactKind::Procedural;
        fact.origin = Origin::Observed;
        fact.source = source;
        fact.recorded_at = JournalSeq(12);
        fact.valid_to = Some(Timestamp(1_796_990_400_000));
        state.memory.facts.push(fact);
    }
    for (index, reason) in [
        RetireReason::Superseded,
        RetireReason::Contradicted,
        RetireReason::Expired,
        RetireReason::Poisoned,
    ]
    .into_iter()
    .enumerate()
    {
        state.memory.facts[index].retired = Some(Retirement {
            at: JournalSeq(13),
            reason,
            superseded_by: (index == 0).then_some(FactId(2)),
        });
    }

    // Derived structures of the remaining shapes.
    let Recipe::Embedding(embedding) = state.memory.derived[0].recipe.clone() else {
        unreachable!()
    };
    for (corpus, metric, unit) in [
        (Corpus::Messages, Metric::Euclidean, ChunkUnit::Characters),
        (Corpus::Artefacts, Metric::InnerProduct, ChunkUnit::Tokens),
    ] {
        let mut recipe = embedding.clone();
        recipe.over = corpus;
        recipe.metric = metric;
        recipe.chunking.unit = unit;
        recipe.chunking.size = 512;
        recipe.chunking.overlap = 64;
        state.memory.derived.push(Rebuildable {
            recipe: Recipe::Embedding(recipe),
            as_of: JournalSeq(9),
        });
    }
    state.memory.derived.push(Rebuildable {
        recipe: Recipe::Summary(SummaryRecipe {
            over: Corpus::Messages,
            model: ModelRef {
                family: "example-model".into(),
                name: "large".into(),
                version: "2026-10".into(),
            },
            max_tokens: 2_000,
        }),
        as_of: JournalSeq(9),
    });

    // Handles, grants, budgets and bound declarations of the remaining kinds.
    let template = state.world.handles[0].clone();
    for (kind, disposition) in [
        (HandleKind::Task, Disposition::Reestablish),
        (HandleKind::Context, Disposition::ViaOrigin),
    ] {
        let mut handle = template.clone();
        handle.kind = kind;
        handle.disposition = disposition;
        state.world.handles.push(handle);
    }
    let mut device_grant = state.capabilities.grants[1].clone();
    device_grant.id.0 = 3;
    device_grant.binding = Binding::Device;
    device_grant.parent = Some(state.capabilities.grants[1].id);
    device_grant.revoked_at = Some(JournalSeq(9));
    state.capabilities.grants.push(device_grant);
    for (id, unit) in [(2, Unit::Tokens), (3, Unit::Calls), (4, Unit::Milliseconds)] {
        state.resources.budgets.push(Budget {
            id: BudgetId(id),
            limit: Quantity {
                unit,
                amount: 1_000,
            },
            consumed: 10,
            set_by: operator.clone(),
        });
    }
    for kind in [
        BoundKind::ModelWeights,
        BoundKind::EncryptedReasoning,
        BoundKind::DeviceHandle,
        BoundKind::PlatformImage,
    ] {
        state.bound.push(BoundDeclaration {
            kind,
            origin: "source-host".into(),
        });
    }

    // An approval that depends on the policy, a fact and an artefact.
    state.execution.approvals[0].depends_on = Some(vec![
        Dependency::Policy {
            digest: state.trust.policy.digest,
        },
        Dependency::Fact {
            id: state.memory.facts[0].id,
        },
        Dependency::Artefact {
            digest: state.world.artefacts[0].digest,
        },
    ]);

    state.check().unwrap();
    let bytes = state.to_bytes();
    assert_eq!(State::from_bytes(&bytes).unwrap(), state);
    validate_cbor_bytes("state", CDDL, &bytes).unwrap();
}

/// What the schema validator rejects, the reference decoder rejects too.
#[test]
fn the_validator_and_the_decoder_agree_on_invalid_states() {
    let valid = state(Point::DuringSubmission).to_bytes();

    // A member the schema does not define.
    let mut extra = valid.clone();
    extra[0] = 0xad;
    extra.extend([0x0c, 0x44, 0xde, 0xad, 0xbe, 0xef]);

    // Another schema version: a later one, and the one before.
    let mut newer = state(Point::DuringSubmission);
    newer.version = 3;
    let mut older = state(Point::DuringSubmission);
    older.version = 1;

    // An approval whose list of dependencies is there and empty.
    let mut empty = state(Point::DuringSubmission);
    empty.execution.approvals[0].depends_on = Some(Vec::new());

    for bytes in [extra, newer.to_bytes(), older.to_bytes(), empty.to_bytes()] {
        assert!(validate_cbor_bytes("state", CDDL, &bytes).is_err());
        assert!(State::from_bytes(&bytes).is_err());
    }
}
