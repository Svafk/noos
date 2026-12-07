//! Intent and execution: what the agent is asked to do and how far it got.

use alloc::string::String;
use alloc::vec::Vec;

use minicbor::{Decode, Encode};

use crate::agent::PrincipalId;
use crate::authority::{BudgetId, ToolId};
use crate::effect::ToolCall;
use crate::memory::FactId;
use crate::primitives::{Digest, IdempotencyKey, JournalSeq, Timestamp};

/// Identifies a goal within a state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Encode, Decode)]
#[cbor(transparent)]
pub struct GoalId(#[n(0)] pub u32);

/// Identifies a constraint within a state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Encode, Decode)]
#[cbor(transparent)]
pub struct ConstraintId(#[n(0)] pub u32);

/// Identifies a plan step within a state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Encode, Decode)]
#[cbor(transparent)]
pub struct StepId(#[n(0)] pub u32);

/// Identifies an approval within a state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Encode, Decode)]
#[cbor(transparent)]
pub struct ApprovalId(#[n(0)] pub u32);

/// A standing instruction given by a principal.
///
/// This is the one place where text in the state is an instruction. It is
/// attributed to the principal who gave it and to the journal entry that
/// recorded it. Text anywhere else in the state is data.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Instruction {
    /// The instruction.
    #[n(0)]
    pub text: String,
    /// Who gave it.
    #[n(1)]
    pub set_by: PrincipalId,
    /// The journal entry that records it.
    #[n(2)]
    pub set_at: JournalSeq,
}

/// Where a goal stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Encode, Decode)]
#[cbor(index_only)]
pub enum GoalStatus {
    /// The agent is working towards the goal.
    #[n(0)]
    Active,
    /// The goal was reached.
    #[n(1)]
    Achieved,
    /// The goal was given up or withdrawn.
    #[n(2)]
    Abandoned,
}

/// Something the agent is asked to achieve.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Goal {
    /// Identifies the goal within the state.
    #[n(0)]
    pub id: GoalId,
    /// The goal, in words.
    #[n(1)]
    pub statement: String,
    /// Where the goal stands.
    #[n(2)]
    pub status: GoalStatus,
    /// Who set the goal.
    #[n(3)]
    pub set_by: PrincipalId,
    /// The journal entry that records it.
    #[n(4)]
    pub set_at: JournalSeq,
    /// The goal this one serves.
    #[n(5)]
    pub parent: Option<GoalId>,
}

/// A rule the agent must keep while it pursues its goals.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub enum Rule {
    /// Nothing is attempted after this time.
    #[n(0)]
    Deadline {
        /// The deadline.
        #[n(0)]
        at: Timestamp,
    },
    /// A call to the tool needs the approval of the named principal.
    #[n(1)]
    ApprovalRequired {
        /// The tool.
        #[n(0)]
        tool: ToolId,
        /// Who must approve.
        #[n(1)]
        approver: PrincipalId,
    },
    /// Spending stays within the budget.
    #[n(2)]
    WithinBudget {
        /// The budget.
        #[n(0)]
        budget: BudgetId,
    },
    /// The tool is never called.
    #[n(3)]
    Forbidden {
        /// The tool.
        #[n(0)]
        tool: ToolId,
    },
}

/// A rule, with who imposed it.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Constraint {
    /// Identifies the constraint within the state.
    #[n(0)]
    pub id: ConstraintId,
    /// The rule.
    #[n(1)]
    pub rule: Rule,
    /// Who imposed it.
    #[n(2)]
    pub set_by: PrincipalId,
    /// The journal entry that records it.
    #[n(3)]
    pub set_at: JournalSeq,
}

/// Intent.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Intent {
    /// Standing instructions, in the order they were given.
    #[n(0)]
    pub instructions: Vec<Instruction>,
    /// The goals, in ascending order of identifier.
    #[n(1)]
    pub goals: Vec<Goal>,
    /// The constraints, in ascending order of identifier.
    #[n(2)]
    pub constraints: Vec<Constraint>,
}

/// What a plan step does.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub enum Action {
    /// The model decides something. Nothing outside the agent changes.
    #[n(0)]
    Decide,
    /// A tool is called.
    #[n(1)]
    Call {
        /// The tool.
        #[n(0)]
        tool: ToolId,
    },
    /// The agent obtains the approval that the call of a later step needs.
    /// The step is done when an approval of that call is granted.
    #[n(2)]
    AwaitApproval {
        /// The step whose call needs the approval.
        #[n(0)]
        of: StepId,
    },
}

/// Why a step cannot proceed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Encode, Decode)]
#[cbor(index_only)]
pub enum BlockReason {
    /// The host does not offer a tool the step needs.
    #[n(0)]
    MissingTool,
    /// No valid grant covers the step.
    #[n(1)]
    MissingGrant,
    /// A budget is exhausted.
    #[n(2)]
    BudgetExhausted,
    /// An effect of the step is unresolved and may not be retried.
    #[n(3)]
    NeedsHuman,
}

/// Where a plan step stands.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub enum StepStatus {
    /// Not started.
    #[n(0)]
    Pending,
    /// An effect of the step was announced in the journal and has no
    /// recorded result yet. A runtime that resumes the agent reconciles the
    /// effect before it does anything else with the step.
    #[n(1)]
    Started {
        /// The effect.
        #[n(0)]
        effect: IdempotencyKey,
    },
    /// Completed.
    #[n(2)]
    Done {
        /// The journal entry that records the completion.
        #[n(0)]
        at: JournalSeq,
    },
    /// Failed.
    #[n(3)]
    Failed {
        /// The journal entry that records the failure.
        #[n(0)]
        at: JournalSeq,
    },
    /// Parked with a recorded reason. A blocked step is never replaced by
    /// another action silently.
    #[n(4)]
    Blocked {
        /// Why it cannot proceed.
        #[n(0)]
        reason: BlockReason,
    },
}

/// One step of the plan.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Step {
    /// Identifies the step within the state.
    #[n(0)]
    pub id: StepId,
    /// The goal the step serves.
    #[n(1)]
    pub goal: GoalId,
    /// What the step is for, in words. Nothing is decided by reading it.
    #[n(2)]
    pub summary: String,
    /// What the step does.
    #[n(3)]
    pub action: Action,
    /// Where the step stands.
    #[n(4)]
    pub status: StepStatus,
    /// The steps that must be done before this one starts.
    #[n(5)]
    pub after: Vec<StepId>,
}

/// The decision on an approval.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub enum Decision {
    /// Not decided yet.
    #[n(0)]
    Pending,
    /// Approved.
    #[n(1)]
    Granted {
        /// The journal entry that records the approval.
        #[n(0)]
        at: JournalSeq,
    },
    /// Refused.
    #[n(2)]
    Denied {
        /// The journal entry that records the refusal.
        #[n(0)]
        at: JournalSeq,
    },
}

/// A request for a principal's approval of one exact tool call.
///
/// An approval covers the call it holds and no other. A call that differs in
/// any argument is not approved.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Approval {
    /// Identifies the approval within the state.
    #[n(0)]
    pub id: ApprovalId,
    /// The step whose call needs the approval.
    #[n(1)]
    pub step: StepId,
    /// Who is asked.
    #[n(2)]
    pub approver: PrincipalId,
    /// The call that is to be approved, exactly as it will be made.
    #[n(3)]
    pub call: ToolCall,
    /// The journal entry that records the request.
    #[n(4)]
    pub requested_at: JournalSeq,
    /// The decision.
    #[n(5)]
    pub decision: Decision,
    /// When an undecided request lapses.
    #[n(6)]
    pub expires_at: Option<Timestamp>,
    /// The effect the approval was used for. An approval is used once: it is
    /// set when the call is announced, and replaced only after that effect
    /// is known not to have happened. It stays set after the effect is
    /// settled and no longer listed.
    #[n(7)]
    pub used_by: Option<IdempotencyKey>,
    /// What the approval was decided on besides its call. Absent if it
    /// depends on nothing else; never present and empty. In ascending order,
    /// no dependency twice.
    #[n(8)]
    pub depends_on: Option<Vec<Dependency>>,
}

/// Something an approval was decided on besides its call. An approval
/// covers its call only while each of its dependencies still holds in the
/// state (PAS-0003, section 6.2).
///
/// Dependencies are ordered by kind, then by digest or identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Encode, Decode)]
pub enum Dependency {
    /// The policy with this digest: it holds while the state's policy
    /// reference has this digest.
    #[n(0)]
    Policy {
        /// The digest of the policy.
        #[n(0)]
        digest: Digest,
    },
    /// The fact with this identifier: it holds while the state has the fact
    /// and the fact is not retired.
    #[n(1)]
    Fact {
        /// The fact.
        #[n(0)]
        id: FactId,
    },
    /// The artefact with this digest: it holds while the state names an
    /// artefact with this digest.
    #[n(2)]
    Artefact {
        /// The digest of the artefact.
        #[n(0)]
        digest: Digest,
    },
}

impl Approval {
    /// The digest of the call that is to be approved. An effect is covered
    /// by the approval if it names this digest.
    pub fn subject(&self) -> Digest {
        self.call.digest()
    }
}

/// Execution.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Execution {
    /// The plan, in ascending order of step identifier.
    #[n(0)]
    pub plan: Vec<Step>,
    /// The step the agent continues with. Absent when the plan is finished.
    #[n(1)]
    pub cursor: Option<StepId>,
    /// The approvals, in ascending order of identifier.
    #[n(2)]
    pub approvals: Vec<Approval>,
}
