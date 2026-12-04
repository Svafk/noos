//! Transactions: the effects the agent attempted and what became of them.
//!
//! This module also defines the content of the journal entries that record
//! a conversation and an action: [`Message`], [`ToolCall`] and
//! [`ToolResult`]. The journal frames, signs and links them.

use alloc::string::String;
use alloc::vec::Vec;

use minicbor::{Decode, Encode};

use crate::agent::PrincipalId;
use crate::authority::{GrantId, Quantity, ToolId};
use crate::memory::ArtefactRef;
use crate::primitives::{Digest, EffectClass, IdempotencyKey, JournalSeq};
use crate::task::StepId;
use crate::value::Value;

/// Who a message is from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Encode, Decode)]
#[cbor(index_only)]
pub enum Role {
    /// A principal.
    #[n(0)]
    Principal,
    /// The agent.
    #[n(1)]
    Agent,
}

/// One part of a message.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub enum Part {
    /// Text.
    #[n(0)]
    Text(#[n(0)] String),
    /// Content stored outside the journal.
    #[n(1)]
    Artefact(#[n(0)] ArtefactRef),
}

/// A message of the conversation. The content of a message entry.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Message {
    /// Who the message is from.
    #[n(0)]
    pub role: Role,
    /// The principal, when the message is from one.
    #[n(1)]
    pub from: Option<PrincipalId>,
    /// The content.
    #[n(2)]
    pub parts: Vec<Part>,
}

/// A call to a tool. The content of an action intent entry.
///
/// The digest of the encoded call is what an approval approves and what an
/// effect record names.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct ToolCall {
    /// The tool.
    #[n(0)]
    pub tool: ToolId,
    /// Digest of the tool schema the arguments conform to.
    #[n(1)]
    pub schema: Digest,
    /// The arguments.
    #[n(2)]
    pub args: Value,
    /// The plan step the call belongs to.
    #[n(3)]
    pub step: Option<StepId>,
    /// The grant the call is made under.
    #[n(4)]
    pub grant: Option<GrantId>,
}

impl ToolCall {
    /// The digest of the encoded call.
    pub fn digest(&self) -> Digest {
        Digest::of(&crate::codec::encode(self))
    }
}

/// How a tool call ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Encode, Decode)]
#[cbor(index_only)]
pub enum ResultStatus {
    /// The tool reported success.
    #[n(0)]
    Succeeded,
    /// The tool reported failure. Nothing was changed.
    #[n(1)]
    Failed,
}

/// What a tool returned. The content of an action result entry.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct ToolResult {
    /// How the call ended.
    #[n(0)]
    pub status: ResultStatus,
    /// What the tool returned.
    #[n(1)]
    pub value: Value,
    /// Content the tool returned that is stored outside the journal.
    #[n(2)]
    pub artefacts: Vec<ArtefactRef>,
}

/// What became of an effect.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub enum EffectStatus {
    /// The intent is in the journal and no result is. Whether the effect
    /// happened is not known. A runtime that resumes the agent reconciles it
    /// before any new action.
    #[n(0)]
    Intended,
    /// The effect happened.
    #[n(1)]
    Confirmed {
        /// The journal entry that records the result.
        #[n(0)]
        at: JournalSeq,
    },
    /// The effect did not happen.
    #[n(2)]
    Failed {
        /// The journal entry that records the result.
        #[n(0)]
        at: JournalSeq,
    },
    /// The effect happened and was undone.
    #[n(3)]
    Compensated {
        /// The journal entry that records the compensation.
        #[n(0)]
        at: JournalSeq,
    },
    /// The effect could not be reconciled and may not be retried. It waits
    /// for a human decision.
    #[n(4)]
    NeedsHuman,
}

impl EffectStatus {
    /// Whether the fate of the effect is still open.
    pub const fn is_open(&self) -> bool {
        matches!(self, EffectStatus::Intended | EffectStatus::NeedsHuman)
    }
}

/// The record of one attempted effect.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Effect {
    /// The key the effect is attempted under.
    #[n(0)]
    pub key: IdempotencyKey,
    /// The tool that is called.
    #[n(1)]
    pub tool: ToolId,
    /// The tool's declared retry behaviour at the time of the intent.
    #[n(2)]
    pub class: EffectClass,
    /// Digest of the encoded tool call.
    #[n(3)]
    pub call: Digest,
    /// The journal entry that records the intent.
    #[n(4)]
    pub intent_at: JournalSeq,
    /// What became of it.
    #[n(5)]
    pub status: EffectStatus,
    /// The plan step the effect belongs to.
    #[n(6)]
    pub step: Option<StepId>,
    /// The grant the call is made under.
    #[n(7)]
    pub grant: Option<GrantId>,
    /// What the effect spends when it happens.
    #[n(8)]
    pub cost: Option<Quantity>,
}

/// Transactions.
///
/// The journal is the source of truth for effects. The state repeats every
/// effect whose fate is open, and may repeat settled ones.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Transactions {
    /// The effects, in ascending order of the journal entry of their intent.
    #[n(0)]
    pub effects: Vec<Effect>,
}
