//! The journal: a hash chain of signed entries in a store, with one writer.
//!
//! [`verify`] checks a whole stored journal from its genesis position.
//! [`Journal`] appends to it. Both treat the store as untrusted: every entry
//! read from it is verified, and nothing is appended that the verification
//! of the result would reject.

use pas_model::{Digest, IdempotencyKey, Timestamp};

use crate::chain::{self, MAX_ENTRY_LEN, Position};
use crate::entry::{Body, Entry, Header};
use crate::envelope::Signer;
use crate::store::{Index, Store};

/// Why a journal was rejected, or an entry could not be appended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error<E> {
    /// The storage engine failed.
    Store(E),
    /// Entry `seq` does not continue the journal.
    Chain {
        /// The position in the store of the offending entry.
        seq: u64,
        /// Why it was rejected.
        error: chain::Error,
    },
    /// The store reports more entries than it returns.
    MissingEntry {
        /// The entry that the store did not return.
        seq: u64,
    },
    /// The journal ends before a position it is known to have reached:
    /// entries were cut from its end, or it was rolled back.
    Truncated {
        /// The number of entries the journal is known to have had.
        known: u64,
        /// The number of entries found.
        found: u64,
    },
    /// The journal passes through another state than the one it is known
    /// to have had at the same sequence number: it was forked or rewritten.
    Diverged {
        /// The sequence number at which the two differ.
        seq: u64,
    },
    /// The action result at `seq` does not answer an action intent: the
    /// entry it names is not the one whose hash it carries, is not an
    /// intent, or has another idempotency key.
    UnmatchedResult {
        /// The position of the result.
        seq: u64,
    },
    /// The action result at `seq` answers an intent that already has a
    /// result.
    DuplicateResult {
        /// The position of the second result.
        seq: u64,
        /// The position of the first result.
        first: u64,
    },
    /// The genesis position given is not that of an empty journal.
    NotGenesis,
    /// A journal is being created in a store that is not empty.
    NotEmpty,
    /// The signer is not the writer of the current epoch.
    NotWriter,
    /// A buffer is too small for the entry.
    BufferFull,
}

impl<E: core::fmt::Display> core::fmt::Display for Error<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Store(error) => write!(f, "storage: {error}"),
            Self::Chain { seq, error } => write!(f, "entry {seq}: {error}"),
            Self::MissingEntry { seq } => write!(f, "entry {seq} is missing from the store"),
            Self::Truncated { known, found } => {
                write!(f, "journal has {found} entries, known to have had {known}")
            }
            Self::Diverged { seq } => write!(f, "journal differs from its known state at {seq}"),
            Self::UnmatchedResult { seq } => {
                write!(f, "result {seq} does not answer an intent with its key")
            }
            Self::DuplicateResult { seq, first } => {
                write!(
                    f,
                    "result {seq} answers an intent already answered by {first}"
                )
            }
            Self::NotGenesis => f.write_str("not a genesis position"),
            Self::NotEmpty => f.write_str("store is not empty"),
            Self::NotWriter => f.write_str("signer is not the current writer"),
            Self::BufferFull => f.write_str("buffer too small"),
        }
    }
}

impl<E: core::fmt::Debug + core::fmt::Display> core::error::Error for Error<E> {}

/// Verifies every entry in `store`, starting from `genesis`, and returns
/// the position after the last one.
///
/// `genesis` is the trust anchor: the journal's identity, its first writer
/// and its first epoch. `known`, if given, is a position the journal is
/// known to have reached, learned from somewhere other than the store, for
/// example from a lease or from the last run. The journal is rejected if it
/// is shorter than `known` or does not pass through it. Without `known`,
/// entries removed from the end of the journal cannot be detected.
///
/// `buffer` holds one entry at a time and must be at least as large as the
/// largest entry; [`MAX_ENTRY_LEN`] always suffices.
pub fn verify<S: Store + ?Sized>(
    store: &S,
    genesis: Position,
    known: Option<&Position>,
    buffer: &mut [u8],
) -> Result<Position, Error<S::Error>> {
    if genesis != Position::genesis(genesis.journal, genesis.writer, genesis.epoch) {
        return Err(Error::NotGenesis);
    }
    let length = store.len().map_err(Error::Store)?;
    let mut position = genesis;
    loop {
        if let Some(known) = known
            && position.seq == known.seq
            && position != *known
        {
            return Err(Error::Diverged { seq: position.seq });
        }
        let seq = position.seq;
        if seq == length {
            break;
        }
        let bytes = store
            .read(seq, buffer)
            .map_err(Error::Store)?
            .ok_or(Error::MissingEntry { seq })?;
        let prev = position.prev;
        let sealed = position
            .accept(bytes)
            .map_err(|error| Error::Chain { seq, error })?;
        if let Body::ActionResult {
            key,
            intent,
            intent_digest,
            ..
        } = sealed.entry.body
        {
            check_result(store, seq, prev, key, intent, intent_digest, buffer)?;
        }
    }
    if let Some(known) = known
        && position.seq < known.seq
    {
        return Err(Error::Truncated {
            known: known.seq,
            found: position.seq,
        });
    }
    Ok(position)
}

/// Checks that the action result at `seq`, whose `prev` is `prev`, answers
/// an action intent with the same key, and is the first result to do so.
///
/// The intent is read from the store and accepted by the hash the result
/// carries. The entries between the two are then walked, each linking to
/// the one before it, and the walk must arrive at `prev`: this ties what
/// the store returns now to the verified chain, so the store cannot hide an
/// earlier result of the same intent.
///
/// The cost is one read and one hash per entry between the intent and its
/// result.
fn check_result<S: Store + ?Sized>(
    store: &S,
    seq: u64,
    prev: Digest,
    key: IdempotencyKey,
    intent: u64,
    intent_digest: Digest,
    buffer: &mut [u8],
) -> Result<(), Error<S::Error>> {
    let read = |at: u64, buffer: &mut [u8]| -> Result<usize, Error<S::Error>> {
        store
            .read(at, buffer)
            .map_err(Error::Store)?
            .map(<[u8]>::len)
            .ok_or(Error::MissingEntry { seq: at })
    };

    let length = read(intent, buffer)?;
    let answered = Entry::open_by_digest(&buffer[..length], &intent_digest)
        .map_err(|_| Error::UnmatchedResult { seq })?;
    match answered.entry.body {
        Body::ActionIntent { key: intended, .. }
            if intended == key && answered.entry.header.seq == intent => {}
        _ => return Err(Error::UnmatchedResult { seq }),
    }

    let mut running = intent_digest;
    for between in intent + 1..seq {
        let length = read(between, buffer)?;
        let bytes = &buffer[..length];
        let digest = Digest(crate::envelope::digest(bytes));
        let broken = Error::Chain {
            seq: between,
            error: chain::Error::BrokenLink,
        };
        let sealed = Entry::open_by_digest(bytes, &digest).map_err(|error| Error::Chain {
            seq: between,
            error: error.into(),
        })?;
        if sealed.entry.header.seq != between || sealed.entry.header.prev != running {
            return Err(broken);
        }
        if let Body::ActionResult { intent: other, .. } = sealed.entry.body
            && other == intent
        {
            return Err(Error::DuplicateResult {
                seq,
                first: between,
            });
        }
        running = digest;
    }
    if running != prev {
        return Err(Error::Chain {
            seq,
            error: chain::Error::BrokenLink,
        });
    }
    Ok(())
}

/// What [`Journal::append`] wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Appended {
    /// The sequence number of the new entry.
    pub seq: u64,
    /// The hash of its signed bytes.
    pub digest: Digest,
    /// The length of its signed bytes, at the start of the `out` buffer.
    pub len: usize,
}

/// A journal that can be appended to.
#[derive(Debug)]
pub struct Journal<S> {
    store: S,
    position: Position,
}

impl<S: Store> Journal<S> {
    /// Starts a new journal in an empty store.
    pub fn create(store: S, genesis: Position) -> Result<Self, Error<S::Error>> {
        if genesis != Position::genesis(genesis.journal, genesis.writer, genesis.epoch) {
            return Err(Error::NotGenesis);
        }
        if !store.is_empty().map_err(Error::Store)? {
            return Err(Error::NotEmpty);
        }
        Ok(Self {
            store,
            position: genesis,
        })
    }

    /// Opens a stored journal after verifying all of it. See [`verify`].
    pub fn open(
        store: S,
        genesis: Position,
        known: Option<&Position>,
        buffer: &mut [u8],
    ) -> Result<Self, Error<S::Error>> {
        let position = verify(&store, genesis, known, buffer)?;
        Ok(Self { store, position })
    }

    /// The position after the last entry.
    ///
    /// Keep it outside the store, or hand it to the next writer, to make a
    /// later truncation detectable.
    pub fn position(&self) -> &Position {
        &self.position
    }

    /// The store.
    pub fn store(&self) -> &S {
        &self.store
    }

    /// Gives the store back.
    pub fn into_store(self) -> S {
        self.store
    }

    /// Signs an entry with `body` and appends it.
    ///
    /// The signer must be the writer of the current epoch. After appending
    /// a lease transfer, the journal accepts only the next writer.
    ///
    /// `scratch` holds the encoded entry while it is signed. The signed
    /// bytes are written to `out`, and are there when this returns. The
    /// entry is durable when this returns `Ok`; an action may be taken only
    /// after its intent has been appended.
    pub fn append<G: Signer + ?Sized>(
        &mut self,
        signer: &G,
        at: Timestamp,
        body: Body<'_>,
        scratch: &mut [u8],
        out: &mut [u8],
    ) -> Result<Appended, Error<S::Error>> {
        if signer.public_key() != self.position.writer {
            return Err(Error::NotWriter);
        }
        let seq = self.position.seq;
        let rejected = |error: chain::Error| Error::Chain { seq, error };

        let entry = Entry {
            header: Header {
                journal: self.position.journal,
                seq,
                prev: self.position.prev,
                epoch: self.position.epoch,
                at,
            },
            body,
        };
        if let Body::ActionResult {
            key,
            intent,
            intent_digest,
            ..
        } = body
            && intent < seq
        {
            check_result(
                &self.store,
                seq,
                self.position.prev,
                key,
                intent,
                intent_digest,
                out,
            )?;
        }

        let limit = out.len().min(MAX_ENTRY_LEN);
        let len = match entry.seal(signer, scratch, &mut out[..limit]) {
            Ok(len) => len,
            Err(crate::entry::Error::BufferFull)
            | Err(crate::entry::Error::Envelope(crate::envelope::Error::BufferFull)) => {
                return Err(
                    if out.len() >= MAX_ENTRY_LEN && scratch.len() >= MAX_ENTRY_LEN {
                        rejected(chain::Error::TooLarge)
                    } else {
                        Error::BufferFull
                    },
                );
            }
            Err(error) => return Err(rejected(error.into())),
        };

        // Check the result exactly as a reader will, before it is stored.
        let mut next = self.position;
        let sealed = next.accept(&out[..len]).map_err(rejected)?;
        let digest = sealed.digest;
        self.store
            .append(seq, &out[..len], &Index::of(&sealed))
            .map_err(Error::Store)?;
        self.position = next;

        Ok(Appended { seq, digest, len })
    }
}
