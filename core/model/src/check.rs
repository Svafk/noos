//! The integrity rules of a state.
//!
//! The schema says what a state may hold. These rules say which states are
//! consistent: every reference resolves, nothing answers what came after
//! it, and no effect exists without the authority and the approval it needs.
//! The rules are numbered as in section 5 of PAS-0001.

use alloc::vec::Vec;
use core::fmt;

use crate::agent::PrincipalId;
use crate::authority::{Grant, GrantId, ToolId, ToolRef};
use crate::effect::EffectStatus;
use crate::memory::{FactId, Origin, Source};
use crate::primitives::{Digest, EffectClass, JournalSeq};
use crate::state::{State, StateError};
use crate::task::{Action, Constraint, Decision, Rule, Step, StepId, StepStatus};

/// An integrity rule of PAS-0001, section 5.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IntegrityRule {
    /// Rule 1: lists are in their stated order and hold no identifier or
    /// idempotency key twice. The dependencies of an approval, if it lists
    /// any, are in order, none twice, and the list is not empty.
    Order,
    /// Rule 2: everything a member names is listed in the state.
    References,
    /// Rule 3: a goal, a step and a grant refer back only to items with a
    /// lower identifier, and nothing refers to itself.
    Acyclic,
    /// Rule 4: no journal position is later than the state, and what answers
    /// something is later than what it answers.
    JournalOrder,
    /// Rule 5: a value is nested no deeper than the encoding accepts.
    ValueDepth,
    /// Rule 6: the origin of a fact agrees with its source.
    Provenance,
    /// Rule 7: a grant with a parent grants no more than the parent.
    Attenuation,
    /// Rule 8: an effect has the class of its tool, is made under a grant
    /// that covers the tool and was in force, and is not on a forbidden tool.
    /// A pure read is the one effect that may name no grant.
    EffectAuthority,
    /// Rule 9: a started step names an open effect of that step.
    StartedStep,
    /// Rule 10: an approval holds the call of its step, and is marked as
    /// used only once it is granted.
    ApprovalCall,
    /// Rule 11: an effect on a tool that needs approval is covered by an
    /// approval of exactly that call, granted before the effect was
    /// announced and not used for another effect.
    ApprovalRequired,
    /// Rule 12: consumption stays within a budget that a constraint
    /// enforces.
    Budget,
}

impl IntegrityRule {
    /// The number of the rule in section 5 of PAS-0001.
    pub const fn number(self) -> u8 {
        self as u8 + 1
    }
}

impl fmt::Display for IntegrityRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "integrity rule {} ({self:?})", self.number())
    }
}

/// Whether the items are in strictly ascending order of their key.
fn ascending<'a, T, K: Ord>(items: &'a [T], key: impl Fn(&'a T) -> K) -> bool {
    items.windows(2).all(|pair| key(&pair[0]) < key(&pair[1]))
}

fn ensure(condition: bool, rule: IntegrityRule) -> Result<(), StateError> {
    if condition {
        Ok(())
    } else {
        Err(StateError::Invalid(rule))
    }
}

/// Whether `child` grants no more than `parent`.
fn attenuates(child: &Grant, parent: &Grant) -> bool {
    let tools = child.tools.iter().all(|tool| parent.tools.contains(tool));
    let limit = match (&parent.limit, &child.limit) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(parent), Some(child)) => child.unit == parent.unit && child.amount <= parent.amount,
    };
    let expiry = match (parent.expires_at, child.expires_at) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(parent), Some(child)) => child <= parent,
    };
    tools && limit && expiry
}

/// The principals whose approval a call to the tool needs.
fn approvers<'a>(
    constraints: &'a [Constraint],
    tool: &'a ToolId,
) -> impl Iterator<Item = &'a PrincipalId> {
    constraints.iter().filter_map(move |c| match &c.rule {
        Rule::ApprovalRequired { tool: t, approver } if t == tool => Some(approver),
        _ => None,
    })
}

impl State {
    /// Checks the integrity rules of the specification and names the first
    /// one that is broken.
    pub fn check(&self) -> Result<(), StateError> {
        use IntegrityRule as R;

        if self.version != crate::SCHEMA_VERSION {
            return Err(StateError::UnsupportedVersion(self.version));
        }

        let principals = &self.trust.principals;
        let tools = &self.capabilities.tools;
        let grants = &self.capabilities.grants;
        let budgets = &self.resources.budgets;
        let goals = &self.intent.goals;
        let constraints = &self.intent.constraints;
        let plan = &self.execution.plan;
        let approvals = &self.execution.approvals;
        let facts = &self.memory.facts;
        let effects = &self.transactions.effects;

        // 1. Order.
        ensure(
            ascending(principals, |p| &p.id)
                && ascending(tools, |t| &t.id)
                && ascending(grants, |g| g.id)
                && ascending(budgets, |b| b.id)
                && ascending(goals, |g| g.id)
                && ascending(constraints, |c| c.id)
                && ascending(plan, |s| s.id)
                && ascending(approvals, |a| a.id)
                && ascending(facts, |f| f.id)
                && ascending(&self.world.observations, |o| &o.subject)
                && ascending(&self.world.artefacts, |a| a.digest)
                && ascending(effects, |e| e.intent_at)
                && approvals.iter().all(|a| {
                    a.depends_on
                        .as_ref()
                        .is_none_or(|list| !list.is_empty() && ascending(list, |d| *d))
                }),
            R::Order,
        )?;
        let mut keys: Vec<_> = effects.iter().map(|e| e.key).collect();
        keys.sort_unstable();
        ensure(ascending(&keys, |key| *key), R::Order)?;

        // 2. References. The lists are sorted, so a lookup is a binary search.
        let principal = |id: &PrincipalId| principals.binary_search_by(|p| p.id.cmp(id)).is_ok();
        let tool = |id: &ToolId| -> Option<&ToolRef> {
            tools
                .binary_search_by(|t| t.id.cmp(id))
                .ok()
                .map(|index| &tools[index])
        };
        let grant = |id: GrantId| -> Option<&Grant> {
            grants
                .binary_search_by(|g| g.id.cmp(&id))
                .ok()
                .map(|index| &grants[index])
        };
        let step = |id: StepId| -> Option<&Step> {
            plan.binary_search_by(|s| s.id.cmp(&id))
                .ok()
                .map(|index| &plan[index])
        };
        let fact = |id: FactId| facts.binary_search_by(|f| f.id.cmp(&id)).is_ok();
        let goal = |id| goals.binary_search_by(|g| g.id.cmp(&id)).is_ok();

        ensure(
            principal(&self.identity.owner)
                && self
                    .intent
                    .instructions
                    .iter()
                    .all(|i| principal(&i.set_by))
                && goals
                    .iter()
                    .all(|g| principal(&g.set_by) && g.parent.is_none_or(goal))
                && constraints.iter().all(|c| {
                    principal(&c.set_by)
                        && match &c.rule {
                            Rule::Deadline { .. } => true,
                            Rule::ApprovalRequired { tool: t, approver } => {
                                tool(t).is_some() && principal(approver)
                            }
                            Rule::WithinBudget { budget } => {
                                budgets.iter().any(|b| b.id == *budget)
                            }
                            Rule::Forbidden { tool: t } => tool(t).is_some(),
                        }
                })
                && budgets.iter().all(|b| principal(&b.set_by)),
            R::References,
        )?;
        ensure(
            tools
                .iter()
                .all(|t| t.compensation.as_ref().is_none_or(|c| tool(c).is_some()))
                && grants.iter().all(|g| {
                    principal(&g.grantor)
                        && g.tools.iter().all(|t| tool(t).is_some())
                        && g.parent.is_none_or(|p| grant(p).is_some())
                }),
            R::References,
        )?;
        ensure(
            plan.iter().all(|s| {
                goal(s.goal)
                    && s.after.iter().all(|a| step(*a).is_some())
                    && match &s.action {
                        Action::Decide => true,
                        Action::Call { tool: t } => tool(t).is_some(),
                        Action::AwaitApproval { of } => step(*of).is_some(),
                    }
            }) && self.execution.cursor.is_none_or(|c| step(c).is_some())
                && approvals.iter().all(|a| {
                    step(a.step).is_some()
                        && principal(&a.approver)
                        && tool(&a.call.tool).is_some()
                        && a.call.grant.is_none_or(|g| grant(g).is_some())
                }),
            R::References,
        )?;
        ensure(
            facts.iter().all(|f| {
                (match &f.source {
                    Source::Principal { id } => principal(id),
                    Source::Tool { tool: t, .. } => tool(t).is_some(),
                    Source::Model { .. } | Source::Import { .. } => true,
                }) && f
                    .retired
                    .as_ref()
                    .is_none_or(|r| r.superseded_by.is_none_or(fact))
            }) && effects.iter().all(|e| {
                tool(&e.tool).is_some()
                    && e.step.is_none_or(|s| step(s).is_some())
                    && e.grant.is_none_or(|g| grant(g).is_some())
            }),
            R::References,
        )?;

        // 3. Nothing refers to itself, directly or through others.
        ensure(
            goals.iter().all(|g| g.parent.is_none_or(|p| p < g.id))
                && grants.iter().all(|g| g.parent.is_none_or(|p| p < g.id))
                && plan.iter().all(|s| {
                    s.after.iter().all(|a| *a < s.id)
                        && !matches!(&s.action, Action::AwaitApproval { of } if *of == s.id)
                })
                && facts.iter().all(|f| {
                    f.retired
                        .as_ref()
                        .is_none_or(|r| r.superseded_by != Some(f.id))
                }),
            R::Acyclic,
        )?;

        // 4. Journal positions.
        let seen = |seq: JournalSeq| seq <= self.as_of;
        ensure(
            self.intent.instructions.iter().all(|i| seen(i.set_at))
                && goals.iter().all(|g| seen(g.set_at))
                && constraints.iter().all(|c| seen(c.set_at))
                && plan.iter().all(|s| match s.status {
                    StepStatus::Done { at } | StepStatus::Failed { at } => seen(at),
                    _ => true,
                })
                && approvals.iter().all(|a| {
                    seen(a.requested_at)
                        && match a.decision {
                            Decision::Pending => true,
                            Decision::Granted { at } | Decision::Denied { at } => {
                                seen(at) && a.requested_at < at
                            }
                        }
                })
                && grants.iter().all(|g| {
                    seen(g.granted_at) && g.revoked_at.is_none_or(|r| seen(r) && g.granted_at < r)
                }),
            R::JournalOrder,
        )?;
        ensure(
            facts.iter().all(|f| {
                seen(f.recorded_at)
                    && match f.source {
                        Source::Tool { result: at, .. } | Source::Model { at } => {
                            at <= f.recorded_at
                        }
                        _ => true,
                    }
                    && f.retired
                        .as_ref()
                        .is_none_or(|r| seen(r.at) && f.recorded_at <= r.at)
            }) && self.memory.derived.iter().all(|d| seen(d.as_of))
                && self.world.observations.iter().all(|o| seen(o.result))
                && self.world.handles.iter().all(|h| seen(h.result))
                && effects.iter().all(|e| {
                    seen(e.intent_at)
                        && match e.status {
                            EffectStatus::Confirmed { at }
                            | EffectStatus::Failed { at }
                            | EffectStatus::Compensated { at } => seen(at) && e.intent_at < at,
                            EffectStatus::Intended | EffectStatus::NeedsHuman => true,
                        }
                }),
            R::JournalOrder,
        )?;

        // 5. Values.
        ensure(
            approvals.iter().all(|a| a.call.args.within_depth())
                && self
                    .world
                    .observations
                    .iter()
                    .all(|o| o.value.within_depth()),
            R::ValueDepth,
        )?;

        // 6. Provenance.
        ensure(
            facts.iter().all(|f| {
                matches!(
                    (f.origin, &f.source),
                    (Origin::Provided, Source::Principal { .. })
                        | (Origin::Observed, Source::Tool { .. })
                        | (Origin::Inferred, Source::Model { .. })
                        | (_, Source::Import { .. })
                )
            }),
            R::Provenance,
        )?;

        // 7. Attenuation.
        ensure(
            grants.iter().all(|g| {
                g.parent
                    .and_then(grant)
                    .is_none_or(|parent| attenuates(g, parent))
            }),
            R::Attenuation,
        )?;

        // 8. Effect authority.
        ensure(
            effects.iter().all(|e| {
                tool(&e.tool).is_some_and(|t| t.effect == e.class)
                    && (e.grant.is_some() || e.class == EffectClass::PureRead)
                    && e.grant.and_then(grant).is_none_or(|g| {
                        g.tools.contains(&e.tool)
                            && g.granted_at < e.intent_at
                            && g.revoked_at.is_none_or(|r| e.intent_at < r)
                    })
                    && !constraints
                        .iter()
                        .any(|c| matches!(&c.rule, Rule::Forbidden { tool: t } if *t == e.tool))
            }),
            R::EffectAuthority,
        )?;

        // 9. Started steps.
        ensure(
            plan.iter().all(|s| match &s.status {
                StepStatus::Started { effect } => effects
                    .iter()
                    .any(|e| e.key == *effect && e.step == Some(s.id) && e.status.is_open()),
                _ => true,
            }),
            R::StartedStep,
        )?;

        // 10. An approval holds the call of its step.
        ensure(
            approvals.iter().all(|a| {
                a.call.step == Some(a.step)
                    && step(a.step).is_some_and(
                        |s| matches!(&s.action, Action::Call { tool: t } if *t == a.call.tool),
                    )
                    && tool(&a.call.tool).is_some_and(|t| t.schema == a.call.schema)
                    && (a.used_by.is_none() || matches!(a.decision, Decision::Granted { .. }))
            }),
            R::ApprovalCall,
        )?;

        // 11. Approval required. Each approved call is hashed once.
        let needs_approval = |t| approvers(constraints, t);
        let gated = effects
            .iter()
            .any(|e| needs_approval(&e.tool).next().is_some());
        let subjects: Vec<Digest> = if gated {
            approvals.iter().map(|a| a.subject()).collect()
        } else {
            Vec::new()
        };
        ensure(
            effects.iter().all(|e| {
                needs_approval(&e.tool).all(|approver| {
                    approvals.iter().zip(&subjects).any(|(a, subject)| {
                        Some(a.step) == e.step
                            && a.approver == *approver
                            && a.call.tool == e.tool
                            && a.call.grant == e.grant
                            && *subject == e.call
                            && matches!(a.decision, Decision::Granted { at } if at < e.intent_at)
                            && (a.used_by == Some(e.key)
                                || matches!(e.status, EffectStatus::Failed { .. }))
                    })
                })
            }),
            R::ApprovalRequired,
        )?;

        // 12. Budgets.
        ensure(
            constraints.iter().all(|c| match &c.rule {
                Rule::WithinBudget { budget } => budgets
                    .iter()
                    .filter(|b| b.id == *budget)
                    .all(|b| b.consumed <= b.limit.amount),
                _ => true,
            }),
            R::Budget,
        )
    }
}
