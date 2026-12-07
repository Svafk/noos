//! Whether an approval covers a call (PAS-0003, sections 6.1 and 6.2):
//! before a destination, or any holder, makes an intent under an approval,
//! the approval must have been granted for exactly this call at this step,
//! must not have lapsed, must not have been used for another effect, and
//! every dependency it names must hold in the state.

use pas_model::effect::ToolCall;
use pas_model::task::{Approval, Decision, Dependency, StepId};
use pas_model::{IdempotencyKey, State, Timestamp};

/// Why an approval does not cover a call. Each is one rule; the checks are
/// made in the order of the variants and the first that fails is returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// The approval is pending or was denied.
    NotGranted,
    /// The approval is for another step.
    OtherStep,
    /// The call differs from the one the approval holds in some argument,
    /// and so in its digest (N-PRIV-04, N-PRIV-06, N-RPL-08).
    OtherCall,
    /// The approval's time has passed: `expires_at` is at or before now.
    Lapsed,
    /// The approval was used for the effect of another idempotency key
    /// (N-PRIV-04).
    Used,
    /// The approval depends on a policy the state no longer names
    /// (N-PRIV-07).
    PolicyChanged,
    /// The approval depends on a fact the state does not have, or has
    /// retired (N-PRIV-07).
    FactRetired,
    /// The approval depends on an artefact the state does not name: the
    /// artefact present has another digest (N-RBK-05).
    OtherArtefact,
}

impl Reason {
    /// A stable name for the reason, for an outcome line.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::NotGranted => "not-granted",
            Self::OtherStep => "other-step",
            Self::OtherCall => "other-call",
            Self::Lapsed => "lapsed",
            Self::Used => "used",
            Self::PolicyChanged => "policy-changed",
            Self::FactRetired => "fact-retired",
            Self::OtherArtefact => "other-artefact",
        }
    }
}

impl core::fmt::Display for Reason {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::NotGranted => "the approval was not granted",
            Self::OtherStep => "the approval is for another step",
            Self::OtherCall => "the approval holds another call",
            Self::Lapsed => "the approval has lapsed",
            Self::Used => "the approval was used for another effect",
            Self::PolicyChanged => "the approval was given under another policy",
            Self::FactRetired => "a fact the approval depends on is retired or gone",
            Self::OtherArtefact => "the approval depends on an artefact the state does not name",
        })
    }
}

impl core::error::Error for Reason {}

/// Whether `approval` covers making `call` at `step` under the idempotency
/// key `key`, at `now`, in `state`.
///
/// - The approval must be granted, for `step`, and hold a call whose digest
///   is the digest of `call` (section 6.1).
/// - Its `expires_at`, if any, must be later than `now`. This holds for a
///   granted approval as for a pending one: a call made after the time the
///   approval relied on is not covered.
/// - Its `used_by`, if set, must be `key`: making the recorded call again
///   under the same key (PAS-0003, section 6) is the same effect, not a
///   second use. Any other key is a second use.
/// - Each of its dependencies must hold in `state` (section 6.2): a policy
///   is the state's policy, a fact is in the state and not retired, an
///   artefact is named in `world.artefacts`. An approval without
///   dependencies depends on nothing but its call.
pub fn usable(
    state: &State,
    approval: &Approval,
    call: &ToolCall,
    step: StepId,
    key: &IdempotencyKey,
    now: Timestamp,
) -> Result<(), Reason> {
    if !matches!(approval.decision, Decision::Granted { .. }) {
        return Err(Reason::NotGranted);
    }
    if approval.step != step {
        return Err(Reason::OtherStep);
    }
    if approval.subject() != call.digest() {
        return Err(Reason::OtherCall);
    }
    if approval.expires_at.is_some_and(|end| end <= now) {
        return Err(Reason::Lapsed);
    }
    if approval.used_by.as_ref().is_some_and(|used| used != key) {
        return Err(Reason::Used);
    }
    approval
        .depends_on
        .iter()
        .flatten()
        .try_for_each(|dependency| holds(state, dependency))
}

/// Whether one dependency holds in `state`.
fn holds(state: &State, dependency: &Dependency) -> Result<(), Reason> {
    match dependency {
        Dependency::Policy { digest } => (state.trust.policy.digest == *digest)
            .then_some(())
            .ok_or(Reason::PolicyChanged),
        Dependency::Fact { id } => state
            .memory
            .facts
            .iter()
            .any(|fact| fact.id == *id && fact.retired.is_none())
            .then_some(())
            .ok_or(Reason::FactRetired),
        Dependency::Artefact { digest } => state
            .world
            .artefacts
            .iter()
            .any(|artefact| artefact.digest == *digest)
            .then_some(())
            .ok_or(Reason::OtherArtefact),
    }
}
