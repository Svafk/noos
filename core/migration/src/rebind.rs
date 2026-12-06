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

/// What a carried grant becomes when the destination's environment offers
/// `offered` for the same capability: the meet of the two in each
/// dimension, so never more than `carried` in any of them.
///
/// - Tools: those in both, in the order of `carried`.
/// - Limit: the lower, if both are in the same unit. A limit in another
///   unit cannot be compared: the carried one stays, so the result is
///   never more than the grant, but it may be more than the issuer offers;
///   such an offer is not honoured as a narrowing. An offer with a limit
///   narrows a grant that has none.
///
/// An offer that shares no tool with the grant gives a grant with no
/// tools; a caller ends the grant rather than keep one that allows
/// nothing.
/// - Expiry: the earlier. An offer with an expiry narrows a grant that has
///   none.
///
/// Every other member is the carried grant's. With no offer, or an offer
/// that is at least as wide in every dimension, the result equals
/// `carried`; a result that differs is a narrowed grant (PAS-0003 §5).
pub fn bound(carried: &Grant, offered: Option<&Grant>) -> Grant {
    let mut bound = carried.clone();
    let Some(offered) = offered else {
        return bound;
    };
    bound.tools.retain(|tool| offered.tools.contains(tool));
    bound.limit = match (&carried.limit, &offered.limit) {
        (Some(mine), Some(theirs)) if mine.unit == theirs.unit && theirs.amount < mine.amount => {
            Some(theirs.clone())
        }
        (None, Some(theirs)) => Some(theirs.clone()),
        (mine, _) => mine.clone(),
    };
    bound.expires_at = match (carried.expires_at, offered.expires_at) {
        (Some(mine), Some(theirs)) => Some(mine.min(theirs)),
        (mine, theirs) => mine.or(theirs),
    };
    bound
}
