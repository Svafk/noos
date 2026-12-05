//! The state of an agent at one point of its journal.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use minicbor::{Decode, Decoder, Encode};

use crate::agent::{Identity, Trust};
use crate::authority::{Capabilities, Resources};
use crate::check::IntegrityRule;
use crate::codec::{StrictError, decode_strict};
use crate::effect::Transactions;
use crate::memory::{Memory, World};
use crate::primitives::JournalSeq;
use crate::task::{Execution, Intent};

/// A class of bound state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Encode, Decode)]
#[cbor(index_only)]
pub enum BoundKind {
    /// Model weights.
    #[n(0)]
    ModelWeights,
    /// Inference caches, such as a key-value or prompt cache.
    #[n(1)]
    InferenceCache,
    /// Reasoning that only its provider can read, and provider-signed
    /// compaction blocks.
    #[n(2)]
    EncryptedReasoning,
    /// Identifiers that a model provider keeps for the agent: response,
    /// conversation and session handles.
    #[n(3)]
    ProviderHandle,
    /// Credentials: API keys, tokens, private keys.
    #[n(4)]
    Credential,
    /// Open device handles, sockets and processes.
    #[n(5)]
    DeviceHandle,
    /// A memory image of the host: a virtual machine or container snapshot.
    #[n(6)]
    PlatformImage,
}

/// A statement that the source held bound state of some kind.
///
/// A declaration carries no payload. It tells the destination what it has to
/// establish for itself, and where the source had it from.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct BoundDeclaration {
    /// The class of bound state.
    #[n(0)]
    pub kind: BoundKind,
    /// A label for the model, provider, account or device it is tied to.
    #[n(1)]
    pub origin: String,
}

/// The state of an agent at one point of its journal.
///
/// Every field is portable. Rebuildable state appears as its recipe, in
/// [`Memory::derived`]. Bound state appears as a declaration, in
/// [`State::bound`], and has no other representation.
///
/// [`State::from_bytes`] is the one way to accept bytes as a state. The
/// `Decode` implementation reads the shape alone: it checks neither the
/// schema version, nor that the encoding is the canonical one, nor the
/// integrity rules, and is not an acceptance test.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct State {
    /// The schema version. It is [`crate::SCHEMA_VERSION`].
    #[n(0)]
    pub version: u32,
    /// The last journal entry the state reflects.
    #[n(1)]
    pub as_of: JournalSeq,
    /// Who the agent is.
    #[n(2)]
    pub identity: Identity,
    /// What it is asked to do.
    #[n(3)]
    pub intent: Intent,
    /// How far it got.
    #[n(4)]
    pub execution: Execution,
    /// What it remembers.
    #[n(5)]
    pub memory: Memory,
    /// What it last saw.
    #[n(6)]
    pub world: World,
    /// What it can call and has been allowed to do.
    #[n(7)]
    pub capabilities: Capabilities,
    /// What it attempted.
    #[n(8)]
    pub transactions: Transactions,
    /// Whom it knows and which policy it runs under.
    #[n(9)]
    pub trust: Trust,
    /// What it may spend.
    #[n(10)]
    pub resources: Resources,
    /// The bound state the source held and did not carry.
    #[n(11)]
    pub bound: Vec<BoundDeclaration>,
}

/// Why bytes were not accepted as a state.
#[derive(Debug)]
pub enum StateError {
    /// The state has a schema version this implementation does not know.
    UnsupportedVersion(u32),
    /// The bytes are not a canonical value of the schema.
    Encoding(StrictError),
    /// The state breaks an integrity rule of the specification.
    Invalid(IntegrityRule),
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StateError::UnsupportedVersion(version) => {
                write!(f, "unsupported schema version {version}")
            }
            StateError::Encoding(error) => write!(f, "{error}"),
            StateError::Invalid(rule) => write!(f, "the state breaks {rule}"),
        }
    }
}

impl core::error::Error for StateError {}

/// Reads the schema version of an encoded state without decoding the rest.
fn peek_version(bytes: &[u8]) -> Result<u32, minicbor::decode::Error> {
    let mut d = Decoder::new(bytes);
    let malformed = || minicbor::decode::Error::message("a state starts with its schema version");
    if d.map()?.is_none_or(|len| len == 0) || d.u32()? != 0 {
        return Err(malformed());
    }
    d.u32()
}

impl State {
    /// Encodes the state.
    pub fn to_bytes(&self) -> Vec<u8> {
        crate::codec::encode(self)
    }

    /// Accepts bytes as a state: a known schema version, the canonical
    /// encoding of a value of the closed schema, and every integrity rule
    /// kept. Accepting a state executes nothing.
    pub fn from_bytes(bytes: &[u8]) -> Result<State, StateError> {
        let version = peek_version(bytes)
            .map_err(|error| StateError::Encoding(StrictError::Malformed(error)))?;
        if version != crate::SCHEMA_VERSION {
            return Err(StateError::UnsupportedVersion(version));
        }
        let state: State = decode_strict(bytes).map_err(StateError::Encoding)?;
        state.check()?;
        Ok(state)
    }
}
