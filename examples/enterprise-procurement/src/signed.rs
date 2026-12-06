//! The journal of the scenario as a signed, hash-linked journal.
//!
//! [`write`] signs the entries of [`crate::journal`] and appends them to a
//! `pas-journal` store. [`read`] verifies a stored journal and decodes the
//! content of its entries, so that a state can be compared with what was
//! signed instead of with what a caller says was signed.
//!
//! The signing key is derived from a fixed seed that is printed in this
//! file. It protects nothing and exists so that the example is repeatable.

use ed25519_dalek::SigningKey;
use pas_journal::chain::{MAX_ENTRY_LEN, Position};
use pas_journal::entry::Body;
use pas_journal::journal::{self, Journal};
use pas_journal::store::{MemoryStore, Store};
use pas_model::authority::Grant;
use pas_model::codec::{StrictError, decode_strict, encode};
use pas_model::effect::{Message, ToolCall, ToolResult};
use pas_model::memory::Fact;
use pas_model::{Digest, JournalSeq, SCHEMA_VERSION, Timestamp};

use crate::{Entry, Point, state};

/// The epoch the scenario is written in.
pub const EPOCH: u64 = 1;

/// A store in memory that holds the whole scenario.
pub type Memory = MemoryStore<16_384, 32>;

/// The key that writes the journal of the scenario.
pub fn writer() -> SigningKey {
    SigningKey::from_bytes(b"enterprise-procurement example!!")
}

/// The trust anchor of the journal: the agent, its first writer and its
/// first epoch.
pub fn genesis() -> Position {
    let agent = state(Point::BeforeApproval).identity.agent;
    Position::genesis(agent, writer().verifying_key().to_bytes(), EPOCH)
}

/// Why a stored journal could not be read.
#[derive(Debug)]
pub enum ReadError<E> {
    /// The journal was rejected: a signature, a link or the pairing of a
    /// result with its intent does not hold.
    Journal(journal::Error<E>),
    /// The content of entry `seq` is not the one valid encoding of what its
    /// kind holds.
    Content {
        /// The position of the entry.
        seq: u64,
        /// Why the content was rejected.
        error: StrictError,
    },
    /// Entry `seq` declares a schema this crate does not read.
    Schema {
        /// The position of the entry.
        seq: u64,
        /// The declared version.
        model: u64,
    },
}

/// Signs `entries` and appends them to `store`, which must be empty.
///
/// An entry the state model does not read is written as the declaration of
/// the model schema. Panics if an entry is rejected: the entries of the
/// scenario are valid.
pub fn write<S: Store>(entries: &[Entry], store: S) -> Journal<S>
where
    S::Error: core::fmt::Debug,
{
    let signer = writer();
    let mut journal = Journal::create(store, genesis()).expect("an empty store");
    let mut scratch = vec![0; MAX_ENTRY_LEN];
    let mut out = vec![0; MAX_ENTRY_LEN];
    // The hash of each signed entry: a result carries the hash of its intent.
    let mut digests: Vec<Digest> = Vec::with_capacity(entries.len());
    let created = state(Point::BeforeApproval).identity.created_at;

    for (seq, entry) in (0u64..).zip(entries) {
        let content = match entry {
            Entry::Message(message) => encode(message),
            Entry::Intent { call, .. } => encode(call),
            Entry::Result { result, .. } => encode(result),
            Entry::Fact(fact) => encode(fact),
            Entry::Grant(grant) => encode(grant),
            Entry::Other => Vec::new(),
        };
        let body = match entry {
            Entry::Message(_) => Body::Message(&content),
            Entry::Intent { key, class, .. } => Body::ActionIntent {
                key: *key,
                class: *class,
                call: &content,
            },
            Entry::Result { key, intent, .. } => Body::ActionResult {
                key: *key,
                intent: intent.0,
                intent_digest: digests[intent.0 as usize],
                result: &content,
            },
            Entry::Fact(_) => Body::MemoryFact(&content),
            Entry::Grant(_) => Body::Grant(&content),
            Entry::Other => Body::SchemaDeclaration {
                model: SCHEMA_VERSION.into(),
            },
        };
        // One second for each entry; the time orders nothing.
        let at = Timestamp(created.0 + seq * 1_000);
        let appended = journal
            .append(&signer, at, body, &mut scratch, &mut out)
            .expect("a valid entry");
        digests.push(appended.digest);
    }
    journal
}

/// Verifies the journal in `store` from `genesis` and returns the content of
/// its entries: the entry with sequence number *n* is at index *n*.
///
/// `known`, if given, is a position the journal is known to have reached;
/// see [`pas_journal::journal::verify`].
pub fn read<S: Store>(
    store: &S,
    genesis: Position,
    known: Option<&Position>,
) -> Result<Vec<Entry>, ReadError<S::Error>> {
    let mut buffer = vec![0; MAX_ENTRY_LEN];
    let end = journal::verify(store, genesis, known, &mut buffer).map_err(ReadError::Journal)?;

    let mut entries = Vec::new();
    let mut position = genesis;
    while position.seq < end.seq {
        let seq = position.seq;
        let bytes = store
            .read(seq, &mut buffer)
            .map_err(|error| ReadError::Journal(journal::Error::Store(error)))?
            .ok_or(ReadError::Journal(journal::Error::MissingEntry { seq }))?;
        let sealed = position
            .accept(bytes)
            .map_err(|error| ReadError::Journal(journal::Error::Chain { seq, error }))?;
        let content = |error| ReadError::Content { seq, error };
        entries.push(match sealed.entry.body {
            Body::Message(bytes) => {
                Entry::Message(decode_strict::<Message>(bytes).map_err(content)?)
            }
            Body::ActionIntent { key, class, call } => Entry::Intent {
                key,
                class,
                call: decode_strict::<ToolCall>(call).map_err(content)?,
            },
            Body::ActionResult {
                key,
                intent,
                result,
                ..
            } => Entry::Result {
                key,
                intent: JournalSeq(intent),
                result: decode_strict::<ToolResult>(result).map_err(content)?,
            },
            Body::MemoryFact(bytes) => Entry::Fact(decode_strict::<Fact>(bytes).map_err(content)?),
            Body::Grant(bytes) => Entry::Grant(decode_strict::<Grant>(bytes).map_err(content)?),
            Body::SchemaDeclaration { model } if model != u64::from(SCHEMA_VERSION) => {
                return Err(ReadError::Schema { seq, model });
            }
            Body::SchemaDeclaration { .. }
            | Body::LeaseTransfer { .. }
            | Body::CertifiedTransfer { .. }
            | Body::Checkpoint { .. } => Entry::Other,
        });
    }
    Ok(entries)
}
