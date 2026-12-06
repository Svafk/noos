//! The authority of a fork (`specification/ownership.md`, section 8).
//!
//! A fork has authority that is narrowed or divided from its parent's, never
//! more. [`Shares::attenuate`] checks every grant of a fork against the
//! parent grant it names, and keeps, for each parent grant with a limit,
//! the sum of the limits given to all of its forks so far; [`Shares::left`]
//! is what remains of the limit for the parent itself. Parent and forks
//! together can never spend more than the parent's limit.
//!
//! The parent's grants must come from the parent's verified state; this
//! module does not verify them.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use pas_model::AgentId;
use pas_model::authority::{Binding, Grant, GrantId};

/// Why a fork's grant is not attenuated from its parent's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Widening {
    /// The grant names no parent grant, or one the parent does not have.
    NoParent(GrantId),
    /// The parent grant has been revoked.
    Revoked(GrantId),
    /// The grant is for another capability than its parent.
    Capability(GrantId),
    /// The grant allows a tool its parent does not.
    Tool(GrantId),
    /// The grant lasts longer than its parent, or has no end when its parent
    /// has one.
    Expiry(GrantId),
    /// The grant can follow the agent where its parent is bound to a device.
    Binding(GrantId),
    /// The grant's limit is in another unit than its parent's, or missing
    /// when its parent has one.
    Unit(GrantId),
    /// The grant's limit, with what the parent has spent and the limits
    /// already given to other forks from the same parent grant, exceeds the
    /// parent's limit.
    Limit(GrantId),
}

/// The limits given to forks from each parent grant.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Shares {
    given: BTreeMap<(AgentId, GrantId), u64>,
}

impl Shares {
    /// No limit given yet.
    pub const fn new() -> Self {
        Self {
            given: BTreeMap::new(),
        }
    }

    /// How much of the limit of `grant` of agent `parent` has been given to
    /// forks.
    pub fn given(&self, parent: &AgentId, grant: GrantId) -> u64 {
        self.given.get(&(*parent, grant)).copied().unwrap_or(0)
    }

    /// What is left of the limit of `grant` of agent `parent` for the
    /// parent itself, once the shares given to forks are taken out: the
    /// parent may spend no more than this under the grant. `None` if the
    /// grant has no limit.
    pub fn left(&self, parent: &AgentId, grant: &Grant) -> Option<u64> {
        grant
            .limit
            .as_ref()
            .map(|limit| limit.amount.saturating_sub(self.given(parent, grant.id)))
    }

    /// Checks that every grant of a fork of `parent` is attenuated from the
    /// parent grant it names, and records the limits it takes. If any grant
    /// is not, nothing is recorded.
    ///
    /// `spent` is what the parent has spent so far under each of its grants,
    /// from its verified state. A fork can take only what the parent has
    /// neither spent nor given to other forks, and what it takes is no
    /// longer the parent's: the limit is divided, not copied.
    pub fn attenuate(
        &mut self,
        parent: &AgentId,
        parent_grants: &[Grant],
        spent: &[(GrantId, u64)],
        fork_grants: &[Grant],
    ) -> Result<(), Widening> {
        let mut taken: Vec<(GrantId, u64)> = Vec::new();
        for grant in fork_grants {
            let id = grant.id;
            let from = grant
                .parent
                .and_then(|named| parent_grants.iter().find(|p| p.id == named))
                .ok_or(Widening::NoParent(id))?;
            if from.revoked_at.is_some() {
                return Err(Widening::Revoked(id));
            }
            if grant.capability != from.capability {
                return Err(Widening::Capability(id));
            }
            if !grant.tools.iter().all(|tool| from.tools.contains(tool)) {
                return Err(Widening::Tool(id));
            }
            if let Some(end) = from.expires_at
                && grant.expires_at.is_none_or(|own| own > end)
            {
                return Err(Widening::Expiry(id));
            }
            if from.binding == Binding::Device && grant.binding != Binding::Device {
                return Err(Widening::Binding(id));
            }
            if let Some(limit) = &from.limit {
                let own = grant
                    .limit
                    .as_ref()
                    .filter(|own| own.unit == limit.unit)
                    .ok_or(Widening::Unit(id))?;
                let spent = spent
                    .iter()
                    .filter(|(grant, _)| *grant == from.id)
                    .map(|(_, amount)| *amount)
                    .fold(0u64, u64::saturating_add);
                let already = taken
                    .iter()
                    .filter(|(grant, _)| *grant == from.id)
                    .map(|(_, amount)| *amount)
                    .fold(
                        self.given(parent, from.id).saturating_add(spent),
                        u64::saturating_add,
                    );
                if already
                    .checked_add(own.amount)
                    .is_none_or(|total| total > limit.amount)
                {
                    return Err(Widening::Limit(id));
                }
                taken.push((from.id, own.amount));
            }
        }
        for (grant, amount) in taken {
            *self.given.entry((*parent, grant)).or_insert(0) += amount;
        }
        Ok(())
    }
}
