//! What becomes of each grant at a migration: the grant account of the
//! handover (step 5 of PAS-0003) and the re-binding at the destination
//! (step 12).
//!
//! Moving the state does not move authority. A grant is carried only if it
//! was given to the agent, is not revoked and has not expired; every other
//! grant ends. Nothing here narrows a grant or establishes a new one: both
//! need an authorisation that a state does not hold.

use alloc::vec::Vec;

use pas_lease::request::Disposition;
use pas_model::Timestamp;
use pas_model::authority::{Binding, Grant, GrantId};

/// The disposition of one grant at `now`.
pub fn disposition(grant: &Grant, now: Timestamp) -> Disposition {
    let revoked = grant.revoked_at.is_some();
    let expired = grant.expires_at.is_some_and(|end| end <= now);
    let bound = matches!(grant.binding, Binding::Device);
    if revoked || expired || bound {
        Disposition::Ended
    } else {
        Disposition::Carried
    }
}

/// The disposition of every grant at `now`, in the order of `grants`.
pub fn rebind(grants: &[Grant], now: Timestamp) -> Vec<(GrantId, Disposition)> {
    grants
        .iter()
        .map(|grant| (grant.id, disposition(grant, now)))
        .collect()
}
