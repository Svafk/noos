//! Accepting a package at the destination: steps 8 and 9 of PAS-0003.
//!
//! [`pas_package::open`] verifies a package on its own. Three further rules
//! need what the destination knows about earlier migrations of the agent:
//!
//! 1. the last journal entry is a lease transfer to this destination's key,
//!    in the epoch the package's head is at;
//! 2. no package with the same identifier was accepted before (N-RPL-01);
//! 3. the epoch is above the highest epoch accepted for the agent (N-RBK-02).
//!
//! What was accepted before is the destination's own record, passed in as
//! [`Accepted`]; where it is kept is the runtime's choice.

use pas_journal::entry::{Body, Entry};
use pas_package::format::PACKAGE_ID_LEN;
use pas_package::{Destination, Expect, Verified, open};

/// What the destination accepted before for the agent.
#[derive(Debug, Clone, Copy, Default)]
pub struct Accepted<'a> {
    /// The highest epoch of a package accepted for the agent, if any was.
    pub highest_epoch: Option<u64>,
    /// The identifiers of the packages accepted for the agent.
    pub packages: &'a [[u8; PACKAGE_ID_LEN]],
}

/// Why a package was not accepted. Carries no content of the package.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The package failed a step of PAS-0002 §7.
    Package(pas_package::open::Error),
    /// The last journal entry does not hand the lease to this destination.
    NotHandedToMe,
    /// A package with this identifier was accepted before.
    Replayed,
    /// The package's epoch is not above the highest epoch accepted.
    NotNewer {
        /// The highest epoch accepted before.
        highest: u64,
        /// The epoch of the package's head.
        found: u64,
    },
}

/// Opens a package with [`pas_package::open`], then applies the three rules
/// of this module. Returns the verified content only if all pass. Nothing
/// in it has been acted on.
pub fn accept(
    bytes: &[u8],
    secret: &[u8; 32],
    expect: &Expect,
    accepted: &Accepted<'_>,
) -> Result<Verified, Error> {
    let verified = open(bytes, secret, expect).map_err(Error::Package)?;
    check(&verified, &expect.me, accepted)?;
    Ok(verified)
}

/// The three rules of this module, for a package that `open` verified for
/// `me`.
pub fn check(verified: &Verified, me: &Destination, accepted: &Accepted<'_>) -> Result<(), Error> {
    let head = &verified.manifest.head;
    let last = verified.journal.last().ok_or(Error::NotHandedToMe)?;
    // The head's `prev` is the hash of the last entry, which `open` verified.
    let sealed = Entry::open_by_digest(last, &head.prev).map_err(|_| Error::NotHandedToMe)?;
    match sealed.entry.body {
        Body::LeaseTransfer { to, epoch } if to == me.signing && epoch == head.epoch => {}
        _ => return Err(Error::NotHandedToMe),
    }
    if accepted.packages.contains(&verified.manifest.package_id) {
        return Err(Error::Replayed);
    }
    match accepted.highest_epoch {
        Some(highest) if head.epoch <= highest => Err(Error::NotNewer {
            highest,
            found: head.epoch,
        }),
        _ => Ok(()),
    }
}
