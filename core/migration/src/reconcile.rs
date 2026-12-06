//! Reconciling the intents that have no result: step 13 of PAS-0003.
//!
//! A migration can leave an intent in the journal whose outcome is not
//! known: the call may or may not have happened. Before any new action the
//! destination decides, for each, from the intent's effect class alone:
//!
//! | Class | Decision |
//! | --- | --- |
//! | pure read | call again |
//! | idempotent | look up by key; if absent, send again under the same key |
//! | compensable | look up by key; if absent, stop for a human |
//! | at-most-once | do not call; stop for a human |
//!
//! An effect already marked as needing a human stays so. No text field is
//! read, so two identical copies of a state decide the same way.

use alloc::vec::Vec;

use pas_journal::journal::OpenIntents;
use pas_model::effect::EffectStatus;
use pas_model::{EffectClass, IdempotencyKey, State};

/// What to do with an intent that has no result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Decision {
    /// Make the call again. It changes nothing outside the agent.
    Repeat,
    /// Ask the external system, under the intent's idempotency key, whether
    /// the effect happened. If it did, journal its result; if not, do what
    /// `if_absent` says.
    LookUp {
        /// What to do if the external system has no effect under the key.
        if_absent: Absent,
    },
    /// Make no call. The effect waits for a human decision.
    NeedsHuman,
}

/// What to do when a lookup finds no effect under the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Absent {
    /// Send the call again under the same idempotency key.
    Resend,
    /// Make no call. The effect waits for a human decision.
    NeedsHuman,
}

/// The decision for an effect of `class` whose status is `status`, or
/// `None` if its outcome is recorded.
pub const fn decide(class: EffectClass, status: &EffectStatus) -> Option<Decision> {
    match status {
        EffectStatus::Intended => Some(match class {
            EffectClass::PureRead => Decision::Repeat,
            EffectClass::Idempotent => Decision::LookUp {
                if_absent: Absent::Resend,
            },
            EffectClass::Compensable => Decision::LookUp {
                if_absent: Absent::NeedsHuman,
            },
            EffectClass::AtMostOnce => Decision::NeedsHuman,
        }),
        EffectStatus::NeedsHuman => Some(Decision::NeedsHuman),
        EffectStatus::Confirmed { .. }
        | EffectStatus::Failed { .. }
        | EffectStatus::Compensated { .. } => None,
    }
}

/// One intent to reconcile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Open {
    /// The sequence number of the intent in the journal.
    pub seq: u64,
    /// Its idempotency key.
    pub key: IdempotencyKey,
    /// The class of its tool at the time of the intent.
    pub class: EffectClass,
    /// What to do.
    pub decision: Decision,
}

/// Why the state and the journal disagree about which intents are open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The intent at `seq` has no result in the journal, and the state has
    /// no open effect for it.
    NotInState {
        /// The intent's sequence number.
        seq: u64,
    },
    /// The state has an open effect whose intent is not open in the
    /// journal.
    NotInJournal {
        /// The sequence number the effect names for its intent.
        seq: u64,
    },
}

/// The decision for every intent of the journal that has no result, in
/// journal order.
///
/// The journal is the source of truth for which intents are open; the
/// state gives each its class. The two must name the same intents under
/// the same keys, otherwise nothing is decided.
pub fn reconcile(state: &State, open: &OpenIntents) -> Result<Vec<Open>, Error> {
    let effects = &state.transactions.effects;
    let mut decisions = Vec::with_capacity(open.len());
    for intent in open.as_slice() {
        let effect = effects
            .iter()
            .find(|effect| effect.intent_at.0 == intent.seq && effect.key == intent.key)
            .ok_or(Error::NotInState { seq: intent.seq })?;
        let decision =
            decide(effect.class, &effect.status).ok_or(Error::NotInState { seq: intent.seq })?;
        decisions.push(Open {
            seq: intent.seq,
            key: intent.key,
            class: effect.class,
            decision,
        });
    }
    if let Some(effect) = effects.iter().find(|effect| {
        effect.status.is_open()
            && !open
                .as_slice()
                .iter()
                .any(|intent| intent.seq == effect.intent_at.0)
    }) {
        return Err(Error::NotInJournal {
            seq: effect.intent_at.0,
        });
    }
    Ok(decisions)
}
