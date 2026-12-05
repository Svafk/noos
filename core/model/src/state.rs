//! The state of an agent at one point of its journal.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use minicbor::{Decode, Decoder, Encode};

use crate::agent::{Identity, PrincipalId, Trust};
use crate::authority::{Capabilities, Resources, ToolId};
use crate::codec::{StrictError, decode_strict};
use crate::effect::{EffectStatus, Transactions};
use crate::memory::{Memory, World};
use crate::primitives::JournalSeq;
use crate::task::{Action, Decision, Execution, Intent, Rule, StepId, StepStatus};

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
    Invalid(&'static str),
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StateError::UnsupportedVersion(version) => {
                write!(f, "unsupported schema version {version}")
            }
            StateError::Encoding(error) => write!(f, "{error}"),
            StateError::Invalid(rule) => write!(f, "invalid state: {rule}"),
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

/// Whether the items are in strictly ascending order of their key.
fn ascending<'a, T, K: Ord>(items: &'a [T], key: impl Fn(&'a T) -> K) -> bool {
    items.windows(2).all(|pair| key(&pair[0]) < key(&pair[1]))
}

fn ensure(condition: bool, rule: &'static str) -> Result<(), StateError> {
    if condition {
        Ok(())
    } else {
        Err(StateError::Invalid(rule))
    }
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

    /// Checks the integrity rules of the specification.
    pub fn check(&self) -> Result<(), StateError> {
        ensure(
            self.version == crate::SCHEMA_VERSION,
            "the schema version is the supported one",
        )?;

        let principals = &self.trust.principals;
        let tools = &self.capabilities.tools;
        let grants = &self.capabilities.grants;
        let budgets = &self.resources.budgets;
        let goals = &self.intent.goals;
        let plan = &self.execution.plan;
        let approvals = &self.execution.approvals;
        let effects = &self.transactions.effects;

        // Lists of identified items are ordered and free of duplicates.
        ensure(
            ascending(principals, |p| &p.id)
                && ascending(tools, |t| &t.id)
                && ascending(grants, |g| g.id)
                && ascending(budgets, |b| b.id)
                && ascending(goals, |g| g.id)
                && ascending(&self.intent.constraints, |c| c.id)
                && ascending(plan, |s| s.id)
                && ascending(approvals, |a| a.id)
                && ascending(&self.memory.facts, |f| f.id)
                && ascending(&self.world.observations, |o| &o.subject)
                && ascending(&self.world.artefacts, |a| a.digest)
                && ascending(effects, |e| e.intent_at),
            "identified items are in ascending order without duplicates",
        )?;
        ensure(
            effects
                .iter()
                .enumerate()
                .all(|(i, e)| effects[..i].iter().all(|other| other.key != e.key)),
            "idempotency keys are unique",
        )?;

        // Every reference resolves.
        let principal = |id: &PrincipalId| principals.iter().any(|p| &p.id == id);
        let tool = |id: &ToolId| tools.iter().find(|t| &t.id == id);
        let step = |id: StepId| plan.iter().find(|s| s.id == id);

        ensure(
            principal(&self.identity.owner)
                && self
                    .intent
                    .instructions
                    .iter()
                    .all(|i| principal(&i.set_by))
                && goals.iter().all(|g| principal(&g.set_by))
                && self.intent.constraints.iter().all(|c| principal(&c.set_by))
                && approvals.iter().all(|a| principal(&a.approver))
                && grants.iter().all(|g| principal(&g.grantor))
                && budgets.iter().all(|b| principal(&b.set_by)),
            "every principal that is referred to is listed",
        )?;
        ensure(
            goals.iter().all(|g| {
                g.parent
                    .is_none_or(|p| p != g.id && goals.iter().any(|o| o.id == p))
            }),
            "a goal's parent is another listed goal",
        )?;
        ensure(
            self.intent.constraints.iter().all(|c| match &c.rule {
                Rule::Deadline { .. } => true,
                Rule::ApprovalRequired { tool: t, approver } => {
                    tool(t).is_some() && principal(approver)
                }
                Rule::WithinBudget { budget } => budgets.iter().any(|b| b.id == *budget),
                Rule::Forbidden { .. } => true,
            }),
            "a constraint refers to listed tools, principals and budgets",
        )?;
        ensure(
            grants.iter().all(|g| {
                g.tools.iter().all(|t| tool(t).is_some())
                    && g.parent
                        .is_none_or(|p| p < g.id && grants.iter().any(|o| o.id == p))
            }),
            "a grant refers to listed tools and to an earlier parent",
        )?;
        ensure(
            plan.iter().all(|s| {
                goals.iter().any(|g| g.id == s.goal)
                    && s.after.iter().all(|a| *a != s.id && step(*a).is_some())
                    && match &s.action {
                        Action::Decide => true,
                        Action::Call { tool: t } => tool(t).is_some(),
                        Action::AwaitApproval { of } => *of != s.id && step(*of).is_some(),
                    }
            }) && self.execution.cursor.is_none_or(|c| step(c).is_some())
                && approvals.iter().all(|a| step(a.step).is_some()),
            "plan steps, the cursor and approvals refer to listed items",
        )?;
        ensure(
            effects.iter().all(|e| {
                tool(&e.tool).is_some_and(|t| t.effect == e.class)
                    && e.step.is_none_or(|s| step(s).is_some())
                    && e.grant.is_none_or(|g| grants.iter().any(|o| o.id == g))
            }),
            "an effect refers to a listed tool with the same effect class, step and grant",
        )?;
        ensure(
            effects.iter().all(|e| e.intent_at <= self.as_of),
            "no effect is later than the state",
        )?;

        // A step that announced an effect points at an effect whose fate is open.
        ensure(
            plan.iter().all(|s| match &s.status {
                StepStatus::Started { effect } => effects
                    .iter()
                    .any(|e| e.key == *effect && e.step == Some(s.id) && e.status.is_open()),
                _ => true,
            }),
            "a started step names an open effect of that step",
        )?;

        // An effect on a tool that needs approval exists only with an
        // approval of exactly that call.
        ensure(
            effects.iter().all(|e| {
                self.intent.constraints.iter().all(|c| match &c.rule {
                    Rule::ApprovalRequired { tool: t, approver } if *t == e.tool => {
                        approvals.iter().any(|a| {
                            Some(a.step) == e.step
                                && a.approver == *approver
                                && a.subject() == e.call
                                && matches!(a.decision, Decision::Granted { .. })
                        })
                    }
                    Rule::Forbidden { tool: t } => *t != e.tool,
                    _ => true,
                })
            }),
            "an effect on a tool that needs approval has a granted approval of that call",
        )?;

        // An approval is used once: it covers one effect, and another only
        // after the earlier one is known not to have happened.
        ensure(
            approvals.iter().all(|a| {
                let subject = a.subject();
                effects
                    .iter()
                    .filter(|e| {
                        e.step == Some(a.step)
                            && e.call == subject
                            && !matches!(e.status, EffectStatus::Failed { .. })
                    })
                    .count()
                    <= 1
            }),
            "an approval covers at most one effect that may have happened",
        )
    }
}
