//! Memory and world: what the agent remembers and what it last saw.

use alloc::string::String;
use alloc::vec::Vec;

use minicbor::{Decode, Encode};

use crate::agent::{ModelRef, PrincipalId};
use crate::authority::ToolId;
use crate::primitives::{AgentId, Digest, JournalSeq, Timestamp};
use crate::value::Value;

/// Identifies a memory fact within a state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Encode, Decode)]
#[cbor(transparent)]
pub struct FactId(#[n(0)] pub u64);

/// What kind of memory a fact is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Encode, Decode)]
#[cbor(index_only)]
pub enum FactKind {
    /// A statement about the world.
    #[n(0)]
    Semantic,
    /// Something that happened.
    #[n(1)]
    Episodic,
    /// How to do something.
    #[n(2)]
    Procedural,
}

/// How the content of a fact came to exist.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Encode, Decode)]
#[cbor(index_only)]
pub enum Origin {
    /// A principal stated it.
    #[n(0)]
    Provided,
    /// The agent observed it through a tool.
    #[n(1)]
    Observed,
    /// A model inferred it.
    #[n(2)]
    Inferred,
}

/// Where a fact came from. Every fact has a source, so that a fact from a
/// source that turns out to be hostile can be found and retired.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub enum Source {
    /// A principal said it.
    #[n(0)]
    Principal {
        /// The principal.
        #[n(0)]
        id: PrincipalId,
    },
    /// A tool returned it.
    #[n(1)]
    Tool {
        /// The tool.
        #[n(0)]
        tool: ToolId,
        /// The journal entry that records the tool's result.
        #[n(1)]
        result: JournalSeq,
    },
    /// A model produced it.
    #[n(2)]
    Model {
        /// The journal entry that records the model's output.
        #[n(0)]
        at: JournalSeq,
    },
    /// It was imported from another agent.
    #[n(3)]
    Import {
        /// The agent it came from.
        #[n(0)]
        from: AgentId,
        /// Digest of the package it arrived in.
        #[n(1)]
        package: Digest,
    },
}

/// Why a fact is no longer current.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Encode, Decode)]
#[cbor(index_only)]
pub enum RetireReason {
    /// A newer fact replaces it.
    #[n(0)]
    Superseded,
    /// It was found to be wrong.
    #[n(1)]
    Contradicted,
    /// Its validity ended.
    #[n(2)]
    Expired,
    /// Its source was found to be hostile.
    #[n(3)]
    Poisoned,
}

/// The end of a fact's currency. A retired fact stays in the state, so that
/// what the agent believed at an earlier point can be answered.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Retirement {
    /// The journal entry that records the retirement.
    #[n(0)]
    pub at: JournalSeq,
    /// Why it was retired.
    #[n(1)]
    pub reason: RetireReason,
    /// The fact that replaces it.
    #[n(2)]
    pub superseded_by: Option<FactId>,
}

/// One remembered fact.
///
/// The content is text and is data. A runtime gives it to a model as
/// something the agent remembers and never as an instruction.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Fact {
    /// Identifies the fact within the state.
    #[n(0)]
    pub id: FactId,
    /// What kind of memory it is.
    #[n(1)]
    pub kind: FactKind,
    /// The fact, in words.
    #[n(2)]
    pub content: String,
    /// How the content came to exist.
    #[n(3)]
    pub origin: Origin,
    /// Where it came from.
    #[n(4)]
    pub source: Source,
    /// The journal entry that records the fact.
    #[n(5)]
    pub recorded_at: JournalSeq,
    /// When the fact started to hold in the world.
    #[n(6)]
    pub valid_from: Option<Timestamp>,
    /// When the fact stopped holding in the world.
    #[n(7)]
    pub valid_to: Option<Timestamp>,
    /// Present once the fact is no longer current.
    #[n(8)]
    pub retired: Option<Retirement>,
}

/// What a derived structure is computed over.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Encode, Decode)]
#[cbor(index_only)]
pub enum Corpus {
    /// The memory facts.
    #[n(0)]
    Facts,
    /// The messages in the journal.
    #[n(1)]
    Messages,
    /// The artefacts.
    #[n(2)]
    Artefacts,
}

/// How distance between embedding vectors is measured.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Encode, Decode)]
#[cbor(index_only)]
pub enum Metric {
    /// Cosine distance.
    #[n(0)]
    Cosine,
    /// Euclidean distance.
    #[n(1)]
    Euclidean,
    /// Inner product.
    #[n(2)]
    InnerProduct,
}

/// The unit in which text is split before it is embedded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Encode, Decode)]
#[cbor(index_only)]
pub enum ChunkUnit {
    /// Each item is embedded whole.
    #[n(0)]
    Whole,
    /// Unicode scalar values.
    #[n(1)]
    Characters,
    /// Tokens of the embedding model.
    #[n(2)]
    Tokens,
}

/// How text is split before it is embedded.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Chunking {
    /// The unit of the sizes below.
    #[n(0)]
    pub unit: ChunkUnit,
    /// The size of a chunk. Zero when items are embedded whole.
    #[n(1)]
    pub size: u32,
    /// How much consecutive chunks overlap.
    #[n(2)]
    pub overlap: u32,
}

/// How an embedding index is computed.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct EmbeddingRecipe {
    /// What is embedded.
    #[n(0)]
    pub over: Corpus,
    /// The embedding model.
    #[n(1)]
    pub model: ModelRef,
    /// The number of dimensions of a vector.
    #[n(2)]
    pub dimensions: u32,
    /// How distance is measured.
    #[n(3)]
    pub metric: Metric,
    /// Whether vectors are normalised to unit length.
    #[n(4)]
    pub normalized: bool,
    /// How text is split.
    #[n(5)]
    pub chunking: Chunking,
}

/// How a summary is computed.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct SummaryRecipe {
    /// What is summarised.
    #[n(0)]
    pub over: Corpus,
    /// The model that writes the summary.
    #[n(1)]
    pub model: ModelRef,
    /// The longest summary, in tokens of that model.
    #[n(2)]
    pub max_tokens: u32,
}

/// How a piece of rebuildable state is computed.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub enum Recipe {
    /// An embedding index.
    #[n(0)]
    Embedding(#[n(0)] EmbeddingRecipe),
    /// A summary.
    #[n(1)]
    Summary(#[n(0)] SummaryRecipe),
}

/// Rebuildable state: the recipe and the point in the journal up to which
/// it was computed. The computed data is not part of the state. A destination
/// rebuilds it, with the recipe's model or with one of its own, and resumes
/// without it if it has to.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Rebuildable {
    /// How it is computed.
    #[n(0)]
    pub recipe: Recipe,
    /// The last journal entry it covered at the source.
    #[n(1)]
    pub as_of: JournalSeq,
}

/// Memory.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Memory {
    /// The facts, in ascending order of identifier.
    #[n(0)]
    pub facts: Vec<Fact>,
    /// The structures derived from memory and from the journal.
    #[n(1)]
    pub derived: Vec<Rebuildable>,
}

/// Something the agent saw in the world, with when it saw it.
///
/// An observation is evidence about the past. Before the agent acts on one
/// after a migration, the plan is checked against the world again.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Observation {
    /// The stable identifier of what was observed.
    #[n(0)]
    pub subject: String,
    /// What was observed.
    #[n(1)]
    pub value: Value,
    /// When it was observed.
    #[n(2)]
    pub observed_at: Timestamp,
    /// The journal entry that records the tool result it comes from.
    #[n(3)]
    pub result: JournalSeq,
    /// After this time the observation is not acted on without a new one.
    #[n(4)]
    pub stale_after: Option<Timestamp>,
}

/// A reference to content that is stored outside the state: a document, a
/// file the agent produced, the result of a tool.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct ArtefactRef {
    /// Digest of the content.
    #[n(0)]
    pub digest: Digest,
    /// The media type of the content.
    #[n(1)]
    pub media_type: String,
    /// The size of the content in bytes.
    #[n(2)]
    pub size: u64,
    /// A name for people to read.
    #[n(3)]
    pub name: Option<String>,
}

/// What kind of thing an external service's identifier names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Encode, Decode)]
#[cbor(index_only)]
pub enum HandleKind {
    /// A record the service keeps, such as an order or a ticket.
    #[n(0)]
    Record,
    /// A task the service runs for the agent.
    #[n(1)]
    Task,
    /// A conversation or context the service keeps with the agent.
    #[n(2)]
    Context,
}

/// What a destination does with an external handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Encode, Decode)]
#[cbor(index_only)]
pub enum Disposition {
    /// The handle is valid from any host.
    #[n(0)]
    Carried,
    /// The destination opens its own session and looks the handle up again.
    #[n(1)]
    Reestablish,
    /// The handle is reachable through the origin host, for a limited time.
    #[n(2)]
    ViaOrigin,
}

/// An identifier that a service the agent acts on gave it, such as the
/// number of a submitted order. Handles of the model provider are bound
/// state and are never recorded here.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Handle {
    /// The stable identifier of the service.
    #[n(0)]
    pub service: String,
    /// What the identifier names.
    #[n(1)]
    pub kind: HandleKind,
    /// The identifier.
    #[n(2)]
    pub id: String,
    /// The journal entry that records the tool result it comes from.
    #[n(3)]
    pub result: JournalSeq,
    /// What a destination does with it.
    #[n(4)]
    pub disposition: Disposition,
}

/// World.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct World {
    /// What the agent saw, in ascending order of subject.
    #[n(0)]
    pub observations: Vec<Observation>,
    /// The artefacts the state refers to, in ascending order of digest.
    #[n(1)]
    pub artefacts: Vec<ArtefactRef>,
    /// The identifiers external services gave the agent.
    #[n(2)]
    pub handles: Vec<Handle>,
}
