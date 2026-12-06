//! Bringing a verified journal into the destination's own store: step 10 of
//! PAS-0003.

use pas_journal::chain::Position;
use pas_journal::journal::{Error, Journal};
use pas_journal::store::{Index, Store};

/// Writes `entries` into the empty `store`, entry by entry as each one is
/// verified from `genesis`, then opens the journal at `head`.
///
/// `entries` are the journal of an accepted package and `head` is its
/// manifest's head. The store must be empty: an import that stopped half
/// way is refused with [`Error::NotEmpty`], and the caller starts again in
/// an empty store from the package it kept. The journal returned ends at
/// `head` exactly.
pub fn import<S: Store, B: AsRef<[u8]>>(
    mut store: S,
    genesis: Position,
    entries: &[B],
    head: &Position,
    buffer: &mut [u8],
) -> Result<Journal<S>, Error<S::Error>> {
    if !store.is_empty().map_err(Error::Store)? {
        return Err(Error::NotEmpty);
    }
    let mut position = genesis;
    for bytes in entries {
        let seq = position.seq;
        let sealed = position
            .accept(bytes.as_ref())
            .map_err(|error| Error::Chain { seq, error })?;
        store
            .append(seq, sealed.bytes, &Index::of(&sealed))
            .map_err(Error::Store)?;
    }
    if position.seq < head.seq {
        return Err(Error::Truncated {
            known: head.seq,
            found: position.seq,
        });
    }
    if position != *head {
        return Err(Error::Diverged { seq: head.seq });
    }
    Journal::open(store, genesis, Some(head), buffer)
}
