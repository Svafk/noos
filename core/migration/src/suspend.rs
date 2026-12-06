//! Suspending an agent at the source: steps 3 and 4 of PAS-0003.

use pas_journal::chain::Position;
use pas_journal::entry::Body;
use pas_journal::envelope::Signer;
use pas_journal::journal::{Error, Journal};
use pas_journal::store::Store;
use pas_model::{Digest, Timestamp};
use sha2::{Digest as _, Sha256};

/// Where the journal stands after [`suspend`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Suspended {
    /// The sequence number of the checkpoint entry, as a package's
    /// `checkpoint` names it.
    pub checkpoint: u64,
    /// The position after the lease transfer: the head the authority learns
    /// with the handover and the head of the package.
    pub head: Position,
}

/// Appends a checkpoint that names the digest of `state`, then a lease
/// transfer to `to` in the next epoch.
///
/// The caller has reached quiescence first: no call is in flight and every
/// intent it made is in the journal. `state` is the PAS-0001 encoding of the
/// state at this point. After this returns, the journal's writer is `to`, and
/// nothing more signed by `signer` is accepted in it: the source is fenced.
pub fn suspend<S: Store, G: Signer + ?Sized>(
    journal: &mut Journal<S>,
    signer: &G,
    at: Timestamp,
    state: &[u8],
    to: [u8; 32],
    scratch: &mut [u8],
    out: &mut [u8],
) -> Result<Suspended, Error<S::Error>> {
    let digest = Digest(Sha256::digest(state).into());
    let checkpoint = journal
        .append(signer, at, Body::Checkpoint { state: digest }, scratch, out)?
        .seq;
    let epoch = journal.position().epoch.saturating_add(1);
    journal.append(signer, at, Body::LeaseTransfer { to, epoch }, scratch, out)?;
    Ok(Suspended {
        checkpoint,
        head: *journal.position(),
    })
}
