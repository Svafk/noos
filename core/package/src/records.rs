//! What the state model reads from journal entries.
//!
//! The journal carries the content of messages, tool calls, tool results,
//! memory facts and grants as opaque data items. This module decodes them
//! with the state model's strict decoder and presents them as
//! [`pas_model::Record`]s, so that a state can be compared with its journal
//! (PAS-0001, section 6).

use alloc::vec::Vec;

use pas_journal::entry::{Body, Sealed};
use pas_model::authority::Grant;
use pas_model::effect::{Message, ToolCall, ToolResult};
use pas_model::memory::Fact;
use pas_model::{EffectClass, IdempotencyKey, JournalSeq, Record, decode_strict};

/// The decoded content of one journal entry, owned.
#[derive(Debug, Clone)]
pub enum Decoded {
    /// A message entry.
    Message(Message),
    /// An action intent entry.
    Intent {
        /// The key in the frame.
        key: IdempotencyKey,
        /// The effect class in the frame.
        class: EffectClass,
        /// The call.
        call: ToolCall,
    },
    /// An action result entry.
    Result {
        /// The key in the frame.
        key: IdempotencyKey,
        /// The intent it answers.
        intent: u64,
        /// The result.
        result: ToolResult,
    },
    /// A memory fact entry.
    Fact(Fact),
    /// A grant entry.
    Grant(Grant),
    /// A lease transfer, checkpoint or schema declaration.
    Other,
}

/// The content of an entry is not the one encoding of a value of the state
/// model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotModelContent;

/// Decodes the model content of a verified entry.
pub fn decode(sealed: &Sealed<'_>) -> Result<Decoded, NotModelContent> {
    let fail = |_| NotModelContent;
    Ok(match sealed.entry.body {
        Body::Message(content) => Decoded::Message(decode_strict(content).map_err(fail)?),
        Body::ActionIntent { key, class, call } => Decoded::Intent {
            key,
            class,
            call: decode_strict(call).map_err(fail)?,
        },
        Body::ActionResult {
            key,
            intent,
            result,
            ..
        } => Decoded::Result {
            key,
            intent,
            result: decode_strict(result).map_err(fail)?,
        },
        Body::MemoryFact(content) => Decoded::Fact(decode_strict(content).map_err(fail)?),
        Body::Grant(content) => Decoded::Grant(decode_strict(content).map_err(fail)?),
        // Later entries follow a model schema this implementation does not
        // read.
        Body::SchemaDeclaration { model } if model != u64::from(pas_model::SCHEMA_VERSION) => {
            return Err(NotModelContent);
        }
        Body::LeaseTransfer { .. }
        | Body::CertifiedTransfer { .. }
        | Body::Checkpoint { .. }
        | Body::SchemaDeclaration { .. } => Decoded::Other,
    })
}

/// Borrows decoded entries as the records the state model reads.
pub fn records(decoded: &[Decoded]) -> Vec<Record<'_>> {
    decoded
        .iter()
        .map(|entry| match entry {
            Decoded::Message(message) => Record::Message(message),
            Decoded::Intent { key, class, call } => Record::Intent {
                key: *key,
                class: *class,
                call,
            },
            Decoded::Result {
                key,
                intent,
                result,
            } => Record::Result {
                key: *key,
                intent: JournalSeq(*intent),
                result,
            },
            Decoded::Fact(fact) => Record::Fact(fact),
            Decoded::Grant(grant) => Record::Grant(grant),
            Decoded::Other => Record::Other,
        })
        .collect()
}
