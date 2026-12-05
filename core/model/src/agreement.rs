//! Agreement of a state with the journal it was captured from.
//!
//! The integrity rules in [`crate::check`] make a state consistent with
//! itself. They cannot show that it tells the truth about the journal: a
//! state that leaves out an intent whose result is unknown is consistent,
//! and a runtime that resumes from it would not know that an effect is
//! half finished. The rules here compare a state with the entries it claims
//! to reflect. They are numbered as in section 6 of PAS-0001.
//!
//! This crate does not read a journal. The caller verifies the journal,
//! decodes the content of its entries and passes them as [`Record`]s.

use alloc::collections::BTreeMap;
use core::fmt;

use crate::authority::{Grant, ToolId};
use crate::effect::{
    Effect, EffectStatus, Message, Part, ResultStatus, Role, ToolCall, ToolResult,
};
use crate::memory::{Fact, Source};
use crate::primitives::{EffectClass, IdempotencyKey, JournalSeq};
use crate::state::State;
use crate::task::Decision;

/// What the state model reads from one journal entry.
#[derive(Clone, Copy, Debug)]
pub enum Record<'a> {
    /// A message entry.
    Message(&'a Message),
    /// An action intent entry.
    Intent {
        /// The key in the frame of the entry.
        key: IdempotencyKey,
        /// The effect class in the frame of the entry.
        class: EffectClass,
        /// The content of the entry.
        call: &'a ToolCall,
    },
    /// An action result entry.
    Result {
        /// The key in the frame of the entry.
        key: IdempotencyKey,
        /// The intent the entry answers.
        intent: JournalSeq,
        /// The content of the entry.
        result: &'a ToolResult,
    },
    /// A memory fact entry.
    Fact(&'a Fact),
    /// A grant entry.
    Grant(&'a Grant),
    /// An entry the state model does not read: a lease transfer, a
    /// checkpoint or a schema declaration.
    Other,
}

/// An agreement rule of PAS-0001, section 6.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AgreementRule {
    /// Rule 1: the journal holds the entry the state was captured at.
    Prefix,
    /// Rule 2: the effects of the state are the effects of the journal, and
    /// every effect whose result is not recorded is listed.
    Effects,
    /// Rule 3: the facts of the state are the facts the journal records.
    Facts,
    /// Rule 4: the grants of the state are the grants the journal records.
    Grants,
    /// Rule 5: an entry that a member names is of the kind, and from the
    /// principal, that the member says.
    Entries,
}

impl AgreementRule {
    /// The number of the rule in section 6 of PAS-0001.
    pub const fn number(self) -> u8 {
        self as u8 + 1
    }
}

impl fmt::Display for AgreementRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "agreement rule {} ({self:?})", self.number())
    }
}

fn ensure(condition: bool, rule: AgreementRule) -> Result<(), AgreementRule> {
    if condition { Ok(()) } else { Err(rule) }
}

fn entry<'a, 'b>(journal: &'a [Record<'b>], at: JournalSeq) -> Option<&'a Record<'b>> {
    journal.get(usize::try_from(at.0).ok()?)
}

/// The latest intent under one idempotency key, and its result.
struct Attempt<'a> {
    class: EffectClass,
    call: &'a ToolCall,
    intent: u64,
    result: Option<(u64, ResultStatus)>,
}

/// The tool whose call the result at `at` answers.
fn tool_of_result<'a>(
    journal: &[Record<'a>],
    at: JournalSeq,
) -> Option<(&'a ToolId, ResultStatus)> {
    let Record::Result { intent, result, .. } = entry(journal, at)? else {
        return None;
    };
    match entry(journal, *intent)? {
        Record::Intent { call, .. } => Some((&call.tool, result.status)),
        _ => None,
    }
}

impl State {
    /// Checks that the state agrees with its journal.
    ///
    /// `journal` holds the entries of the journal from its first, so that
    /// the entry with sequence number *n* is at index *n*. Entries after
    /// the one the state was captured at are ignored. The state is one that
    /// [`State::check`] accepts.
    ///
    /// Returns the first rule that is broken.
    pub fn agrees_with(&self, journal: &[Record<'_>]) -> Result<(), AgreementRule> {
        let journal = usize::try_from(self.as_of.0)
            .ok()
            .and_then(|last| journal.get(..=last))
            .ok_or(AgreementRule::Prefix)?;
        ensure(self.effects_agree(journal), AgreementRule::Effects)?;
        ensure(self.facts_agree(journal), AgreementRule::Facts)?;
        ensure(self.grants_agree(journal), AgreementRule::Grants)?;
        ensure(self.entries_agree(journal), AgreementRule::Entries)
    }

    fn effects_agree(&self, journal: &[Record<'_>]) -> bool {
        let mut attempts: BTreeMap<[u8; 16], Attempt<'_>> = BTreeMap::new();
        for (seq, record) in (0u64..).zip(journal) {
            match *record {
                Record::Intent { key, class, call } => {
                    // A retry repeats the call it retries.
                    if let Some(earlier) = attempts.get(&key.0)
                        && (earlier.class != class || earlier.call != call)
                    {
                        return false;
                    }
                    attempts.insert(
                        key.0,
                        Attempt {
                            class,
                            call,
                            intent: seq,
                            result: None,
                        },
                    );
                }
                Record::Result {
                    key,
                    intent,
                    result,
                } => {
                    // A result of an intent that was retried since does not
                    // settle the retry.
                    if let Some(attempt) = attempts.get_mut(&key.0)
                        && attempt.intent == intent.0
                    {
                        if attempt.result.is_some() {
                            return false;
                        }
                        attempt.result = Some((seq, result.status));
                    }
                }
                _ => {}
            }
        }

        let effects = &self.transactions.effects;
        let listed: BTreeMap<[u8; 16], &Effect> = effects
            .iter()
            .map(|effect| (effect.key.0, effect))
            .collect();
        attempts.iter().all(|(key, attempt)| match listed.get(key) {
            Some(effect) => self.effect_agrees(effect, attempt, journal),
            None => attempt.result.is_some(),
        }) && effects
            .iter()
            .all(|effect| attempts.contains_key(&effect.key.0))
    }

    fn effect_agrees(
        &self,
        effect: &Effect,
        attempt: &Attempt<'_>,
        journal: &[Record<'_>],
    ) -> bool {
        let call = attempt.call;
        let same_call = effect.intent_at.0 == attempt.intent
            && effect.class == attempt.class
            && effect.tool == call.tool
            && effect.step == call.step
            && effect.grant == call.grant
            && effect.call == call.digest();
        let status = match effect.status {
            EffectStatus::Intended => attempt.result.is_none(),
            EffectStatus::Confirmed { at } => {
                attempt.result == Some((at.0, ResultStatus::Succeeded))
            }
            EffectStatus::Failed { at } => attempt.result == Some((at.0, ResultStatus::Failed)),
            EffectStatus::Compensated { at } => {
                let compensation = self
                    .capabilities
                    .tools
                    .iter()
                    .find(|tool| tool.id == effect.tool)
                    .and_then(|tool| tool.compensation.as_ref());
                matches!(attempt.result, Some((result, ResultStatus::Succeeded)) if result < at.0)
                    && compensation.is_some()
                    && tool_of_result(journal, at)
                        == compensation.map(|tool| (tool, ResultStatus::Succeeded))
            }
            EffectStatus::NeedsHuman => attempt.result.is_none(),
        };
        same_call && status
    }

    fn facts_agree(&self, journal: &[Record<'_>]) -> bool {
        let facts = &self.memory.facts;
        let recorded = |fact: &Fact, at: JournalSeq| matches!(entry(journal, at), Some(Record::Fact(entry)) if *entry == fact);
        // Every fact is in the journal as it was recorded, and as it was
        // retired.
        let listed = facts.iter().all(|fact| {
            let mut first = fact.clone();
            first.retired = None;
            recorded(&first, fact.recorded_at)
                && fact
                    .retired
                    .as_ref()
                    .is_none_or(|retired| recorded(fact, retired.at))
        });
        // The journal records no fact, and no change to one, that the state
        // does not hold.
        listed
            && (0u64..).zip(journal).all(|(seq, record)| match record {
                // The facts are in ascending order of identifier.
                Record::Fact(entry) => facts
                    .binary_search_by_key(&entry.id, |fact| fact.id)
                    .is_ok_and(|index| {
                        let fact = &facts[index];
                        fact.recorded_at.0 == seq
                            || fact.retired.as_ref().is_some_and(|r| r.at.0 == seq)
                    }),
                _ => true,
            })
    }

    fn grants_agree(&self, journal: &[Record<'_>]) -> bool {
        let grants = &self.capabilities.grants;
        let recorded = |grant: &Grant, at: JournalSeq| matches!(entry(journal, at), Some(Record::Grant(entry)) if *entry == grant);
        let listed = grants.iter().all(|grant| {
            let mut first = grant.clone();
            first.revoked_at = None;
            recorded(&first, grant.granted_at)
                && grant
                    .revoked_at
                    .is_none_or(|revoked| recorded(grant, revoked))
        });
        listed
            && (0u64..).zip(journal).all(|(seq, record)| match record {
                // The grants are in ascending order of identifier.
                Record::Grant(entry) => grants
                    .binary_search_by_key(&entry.id, |grant| grant.id)
                    .is_ok_and(|index| {
                        let grant = &grants[index];
                        grant.granted_at.0 == seq
                            || grant.revoked_at.is_some_and(|revoked| revoked.0 == seq)
                    }),
                _ => true,
            })
    }

    fn entries_agree(&self, journal: &[Record<'_>]) -> bool {
        let message = |at: JournalSeq| match entry(journal, at) {
            Some(Record::Message(message)) => Some(*message),
            _ => None,
        };
        let is_result = |at: JournalSeq| matches!(entry(journal, at), Some(Record::Result { .. }));

        let instructions = self.intent.instructions.iter().all(|instruction| {
            message(instruction.set_at).is_some_and(|m| {
                m.role == Role::Principal
                    && m.from.as_ref() == Some(&instruction.set_by)
                    && m.parts
                        .iter()
                        .any(|part| matches!(part, Part::Text(text) if *text == instruction.text))
            })
        });
        let goals = self
            .intent
            .goals
            .iter()
            .all(|goal| message(goal.set_at).is_some());
        let constraints = self
            .intent
            .constraints
            .iter()
            .all(|constraint| message(constraint.set_at).is_some());
        let approvals = self.execution.approvals.iter().all(|approval| {
            message(approval.requested_at).is_some()
                && match approval.decision {
                    Decision::Pending => true,
                    Decision::Granted { at } | Decision::Denied { at } => {
                        message(at).is_some_and(|m| {
                            m.role == Role::Principal && m.from.as_ref() == Some(&approval.approver)
                        })
                    }
                }
        });
        let sources = self.memory.facts.iter().all(|fact| match &fact.source {
            Source::Tool { tool, result } => {
                tool_of_result(journal, *result).is_some_and(|(called, _)| called == tool)
            }
            Source::Model { at } => message(*at).is_some_and(|m| m.role == Role::Agent),
            Source::Principal { .. } | Source::Import { .. } => true,
        });
        let world = self
            .world
            .observations
            .iter()
            .all(|observation| is_result(observation.result))
            && self
                .world
                .handles
                .iter()
                .all(|handle| is_result(handle.result));

        instructions && goals && constraints && approvals && sources && world
    }
}
