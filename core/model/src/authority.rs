//! Capabilities and resources: what the agent can call, what it has been
//! allowed to do, and how much it may spend.

use alloc::string::String;
use alloc::vec::Vec;

use minicbor::{Decode, Encode};

use crate::agent::PrincipalId;
use crate::primitives::{Digest, EffectClass, JournalSeq, Timestamp};

/// The stable, semantic identifier of a tool. It is not the name a
/// particular runtime gives the tool.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Encode, Decode)]
#[cbor(transparent)]
pub struct ToolId(#[n(0)] pub String);

impl ToolId {
    /// A tool identifier from text.
    pub fn new(id: &str) -> ToolId {
        ToolId(String::from(id))
    }
}

/// Identifies a grant within a state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Encode, Decode)]
#[cbor(transparent)]
pub struct GrantId(#[n(0)] pub u32);

/// Identifies a budget within a state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Encode, Decode)]
#[cbor(transparent)]
pub struct BudgetId(#[n(0)] pub u32);

/// A tool the agent's plan depends on.
///
/// A destination offers the tool only if it has one with the same identifier
/// and the same schema digest. A tool it does not recognise is denied.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct ToolRef {
    /// The tool's identifier.
    #[n(0)]
    pub id: ToolId,
    /// Digest of the tool's input and output schema.
    #[n(1)]
    pub schema: Digest,
    /// The tool's declared retry behaviour.
    #[n(2)]
    pub effect: EffectClass,
    /// For a compensable tool, the tool that undoes it.
    #[n(3)]
    pub compensation: Option<ToolId>,
}

/// Whether a grant can follow the agent to another host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Encode, Decode)]
#[cbor(index_only)]
pub enum Binding {
    /// The grant was given to the agent. It is re-bound at the destination.
    #[n(0)]
    Agent,
    /// The grant was given to the agent on one device. It lapses when the
    /// agent leaves that device.
    #[n(1)]
    Device,
}

/// Where the credential behind a grant can be obtained again.
///
/// This is a reference. The issuer decides whether the destination receives
/// a credential; the state never holds one.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct CredentialRef {
    /// Identifier of the party that issues the credential.
    #[n(0)]
    pub issuer: String,
    /// The issuer's name for the delegation. It is not a secret and grants
    /// nothing by itself.
    #[n(1)]
    pub handle: String,
}

/// A unit in which a quantity is counted.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub enum Unit {
    /// Minor units of a currency, such as cents.
    #[n(0)]
    Currency {
        /// The ISO 4217 code of the currency.
        #[n(0)]
        code: String,
    },
    /// Model tokens.
    #[n(1)]
    Tokens,
    /// Tool calls.
    #[n(2)]
    Calls,
    /// Milliseconds of wall-clock time.
    #[n(3)]
    Milliseconds,
}

/// An amount in a unit. Amounts are integers; there are no fractions.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Quantity {
    /// The unit.
    #[n(0)]
    pub unit: Unit,
    /// The amount.
    #[n(1)]
    pub amount: u64,
}

/// A record that a principal delegated a capability to the agent.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Grant {
    /// Identifies the grant within the state.
    #[n(0)]
    pub id: GrantId,
    /// The capability that was delegated, by its semantic name.
    #[n(1)]
    pub capability: String,
    /// The tools the grant may be used with.
    #[n(2)]
    pub tools: Vec<ToolId>,
    /// Who delegated it.
    #[n(3)]
    pub grantor: PrincipalId,
    /// The journal entry that records the delegation.
    #[n(4)]
    pub granted_at: JournalSeq,
    /// Whether the grant can follow the agent.
    #[n(5)]
    pub binding: Binding,
    /// Where the credential can be obtained again.
    #[n(6)]
    pub credential: CredentialRef,
    /// When the grant ends.
    #[n(7)]
    pub expires_at: Option<Timestamp>,
    /// The most that may be spent under the grant.
    #[n(8)]
    pub limit: Option<Quantity>,
    /// The grant this one was attenuated from.
    #[n(9)]
    pub parent: Option<GrantId>,
    /// The journal entry that records the revocation, if it was revoked.
    #[n(10)]
    pub revoked_at: Option<JournalSeq>,
}

/// Capabilities.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Capabilities {
    /// The tools the plan depends on, in ascending order of identifier.
    #[n(0)]
    pub tools: Vec<ToolRef>,
    /// The grants, in ascending order of identifier.
    #[n(1)]
    pub grants: Vec<Grant>,
}

/// A limit on what the agent may consume.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Budget {
    /// Identifies the budget within the state.
    #[n(0)]
    pub id: BudgetId,
    /// The limit.
    #[n(1)]
    pub limit: Quantity,
    /// How much has been consumed, in the unit of the limit. The figure is
    /// derived from confirmed effects in the journal.
    #[n(2)]
    pub consumed: u64,
    /// Who set the limit.
    #[n(3)]
    pub set_by: PrincipalId,
}

/// Resources.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Resources {
    /// The budgets, in ascending order of identifier.
    #[n(0)]
    pub budgets: Vec<Budget>,
}
