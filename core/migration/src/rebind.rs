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

/// The destination's decision at step 12 compared with the account of
/// grants the authority kept for the handover (PAS-0003 §5, N-PRIV-09). The
/// result has one disposition per grant of `own`, in its order; a
/// credential may be requested under a grant only if its result is
/// carried, narrowed or new.
///
/// `own` is the destination's decision: for each grant of the state,
/// carried, narrowed or ended (a grant narrowed by [`bound`] and journaled
/// as a child grant is listed under the carried grant's identifier, as
/// narrowed); and, as new, each grant that a grant entry of the new epoch
/// establishes and the state did not hold.
///
/// - A grant the account does not list, or lists as ended, is ended.
/// - A grant both sides carry or narrow gets the lower of the two, carried
///   being above narrowed: the destination may hold less than the account
///   says, never more. The account does not say to what a grant was
///   narrowed, so a result of narrowed for a grant the destination would
///   carry unchanged does not let it use the grant as it is: it uses only a
///   narrower grant it has journaled itself (by [`bound`], from what the
///   issuer offers), and without one it treats the grant as ended.
/// - A new grant is new only if the account lists it as new; any other
///   pairing with new is ended.
/// - A grant the account lists more than once is ended: an account that
///   says two things of a grant authorises neither.
pub fn compare(
    account: &[(u32, Disposition)],
    own: &[(GrantId, Disposition)],
) -> Vec<(GrantId, Disposition)> {
    own.iter()
        .map(|&(grant, mine)| {
            let mut listed = account.iter().filter(|(id, _)| *id == grant.0);
            let theirs = match (listed.next(), listed.next()) {
                (Some(&(_, theirs)), None) => theirs,
                _ => Disposition::Ended,
            };
            (grant, lower(mine, theirs))
        })
        .collect()
}

/// The lower of two dispositions of the same grant.
fn lower(mine: Disposition, theirs: Disposition) -> Disposition {
    use Disposition::{Carried, Ended, Narrowed, New};
    match (mine, theirs) {
        (Carried, Carried) => Carried,
        (Carried | Narrowed, Carried | Narrowed) => Narrowed,
        (New, New) => New,
        _ => Ended,
    }
}
