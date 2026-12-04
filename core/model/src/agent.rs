//! Identity, and trust and policy.

use alloc::string::String;
use alloc::vec::Vec;

use minicbor::{Decode, Encode};

use crate::primitives::{AgentId, Digest, JournalSeq, Timestamp};

/// The stable identifier of a principal: a person, an operator, a service or
/// another agent. It is an identifier, such as a URI, and not a credential.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Encode, Decode)]
#[cbor(transparent)]
pub struct PrincipalId(#[n(0)] pub String);

impl PrincipalId {
    /// A principal identifier from text.
    pub fn new(id: &str) -> PrincipalId {
        PrincipalId(String::from(id))
    }
}

/// Who the agent is.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Identity {
    /// The agent's stable identity.
    #[n(0)]
    pub agent: AgentId,
    /// A name for people to read. It identifies nothing.
    #[n(1)]
    pub name: String,
    /// The principal on whose behalf the agent acts.
    #[n(2)]
    pub owner: PrincipalId,
    /// When the identity was created.
    #[n(3)]
    pub created_at: Timestamp,
    /// Present if this identity was created by a fork.
    #[n(4)]
    pub forked_from: Option<ForkOrigin>,
}

/// The point at which a forked identity left its parent.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct ForkOrigin {
    /// The identity that was forked.
    #[n(0)]
    pub parent: AgentId,
    /// The last entry of the parent's journal that the fork shares.
    #[n(1)]
    pub parent_seq: JournalSeq,
}

/// What kind of party a principal is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Encode, Decode)]
#[cbor(index_only)]
pub enum PrincipalKind {
    /// A person.
    #[n(0)]
    User,
    /// The party that runs the agent's hosts.
    #[n(1)]
    Operator,
    /// An external service.
    #[n(2)]
    Service,
    /// Another agent.
    #[n(3)]
    Agent,
}

/// A party the agent knows by identifier.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Principal {
    /// The principal's identifier.
    #[n(0)]
    pub id: PrincipalId,
    /// What kind of party it is.
    #[n(1)]
    pub kind: PrincipalKind,
    /// A name for people to read.
    #[n(2)]
    pub name: String,
}

/// The policy the agent runs under, named by the digest of the policy
/// artefact. A destination that cannot load exactly this artefact does not
/// resume the agent.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct PolicyRef {
    /// Digest of the policy artefact.
    #[n(0)]
    pub digest: Digest,
    /// The policy's name.
    #[n(1)]
    pub name: String,
    /// The policy's version.
    #[n(2)]
    pub version: u32,
}

/// A model, named so that a destination can tell whether it has the same
/// one. The name is a label: it carries no account, endpoint or handle.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct ModelRef {
    /// The model family.
    #[n(0)]
    pub family: String,
    /// The model name within the family.
    #[n(1)]
    pub name: String,
    /// The model version or revision.
    #[n(2)]
    pub version: String,
}

/// A runtime implementation and its version.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct RuntimeRef {
    /// The runtime's name.
    #[n(0)]
    pub name: String,
    /// The runtime's version.
    #[n(1)]
    pub version: String,
}

/// What executed the agent when the state was captured.
///
/// Whether the agent is still "the same" after the model or runtime changes
/// is a decision for the parties that rely on it. The profile gives them the
/// facts to decide on.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct ExecutionProfile {
    /// The model that made the agent's decisions.
    #[n(0)]
    pub model: ModelRef,
    /// The runtime that enforced them.
    #[n(1)]
    pub runtime: RuntimeRef,
}

/// Trust and policy.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Trust {
    /// The principals the rest of the state refers to, in ascending order of
    /// identifier.
    #[n(0)]
    pub principals: Vec<Principal>,
    /// The policy in force.
    #[n(1)]
    pub policy: PolicyRef,
    /// The model and runtime in use when the state was captured.
    #[n(2)]
    pub profile: ExecutionProfile,
}
