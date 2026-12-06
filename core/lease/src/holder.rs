//! The holder's side of the lease: when it may act
//! (`specification/ownership.md`, section 6.1).

use pas_model::{AgentId, Timestamp};

use crate::request::Instance;

/// What a runtime instance knows of the lease it holds.
///
/// A `Holder` is made only from an accepted activation, and it answers one
/// question: may the instance start an external effect now? It may not at
/// or after `T − M` from the moment it sent its last accepted renewal, by
/// its own clock, where `T` is the term of the lease and `M` the safety
/// margin. An instance that cannot reach the authority therefore stops
/// before its lease expires there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Holder {
    journal: AgentId,
    epoch: u64,
    instance: Instance,
    /// `T − M`, in milliseconds.
    window: u64,
    /// When the instance sent its last accepted activation or renewal, by
    /// its own clock.
    sent: Timestamp,
}

impl Holder {
    /// The holder after an accepted activation that it sent at `sent`, for
    /// a lease of `term` milliseconds with a safety margin of `margin`
    /// milliseconds.
    pub const fn activated(
        journal: AgentId,
        epoch: u64,
        instance: Instance,
        term: u64,
        margin: u64,
        sent: Timestamp,
    ) -> Self {
        Self {
            journal,
            epoch,
            instance,
            window: term.saturating_sub(margin),
            sent,
        }
    }

    /// Records an accepted renewal that the instance sent at `sent`.
    pub fn renewed(&mut self, sent: Timestamp) {
        if sent > self.sent {
            self.sent = sent;
        }
    }

    /// Records an accepted abort, after which the instance holds the lease
    /// in `epoch`; it sent the request at `sent`.
    pub fn aborted(&mut self, epoch: u64, sent: Timestamp) {
        self.epoch = epoch;
        self.renewed(sent);
    }

    /// Whether the instance may start an external effect other than a pure
    /// read, or request a credential, at `now` by its own clock.
    pub const fn may_act(&self, now: Timestamp) -> bool {
        now.0 < self.sent.0.saturating_add(self.window)
    }

    /// The agent.
    pub const fn journal(&self) -> AgentId {
        self.journal
    }

    /// The epoch of the lease: the fencing token.
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The instance.
    pub const fn instance(&self) -> Instance {
        self.instance
    }
}
