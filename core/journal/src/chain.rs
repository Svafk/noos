//! The hash chain: what makes a sequence of signed entries one journal.
//!
//! A [`Position`] is the point at which the next entry attaches: which
//! journal, which sequence number, the hash of the entry before it, and who
//! may write it in which epoch. [`Position::accept`] checks one signed entry
//! against the position and moves the position past it. A journal is valid
//! if its entries are accepted one after another from its genesis position.
//!
//! An entry that was modified fails its signature. An entry that is
//! missing, repeated or out of place has the wrong sequence number or the
//! wrong `prev`. Entries cut from the end leave no trace in what remains,
//! so they are detected only against a position known from elsewhere; see
//! [`crate::journal::verify`].

use pas_model::{AgentId, Digest};

use crate::entry::{self, Body, Entry, GENESIS_PREV, Sealed};
use crate::envelope::KEY_LEN;

/// The largest signed entry, in bytes.
///
/// Larger content is stored outside the journal and referred to by its
/// digest. The bound lets constrained implementations and storage adapters
/// work with fixed buffers.
pub const MAX_ENTRY_LEN: usize = 65_536;

/// Why a signed entry does not continue a journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The signed entry is longer than [`MAX_ENTRY_LEN`].
    TooLarge,
    /// The entry is not a valid signed entry of the expected writer.
    Entry(entry::Error),
    /// The entry belongs to another journal.
    WrongJournal,
    /// The entry is not the next in sequence: one or more entries are
    /// missing, repeated or out of order.
    OutOfSequence {
        /// The sequence number that continues the journal.
        expected: u64,
        /// The sequence number of the entry.
        found: u64,
    },
    /// The entry does not link to the entry before it.
    BrokenLink,
    /// The entry was written in another epoch than the current one.
    WrongEpoch {
        /// The current epoch.
        expected: u64,
        /// The epoch of the entry.
        found: u64,
    },
    /// The journal cannot hold another entry.
    SequenceExhausted,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooLarge => f.write_str("signed entry too large"),
            Self::Entry(error) => write!(f, "{error}"),
            Self::WrongJournal => f.write_str("entry of another journal"),
            Self::OutOfSequence { expected, found } => {
                write!(f, "entry {found} where entry {expected} is expected")
            }
            Self::BrokenLink => f.write_str("entry does not link to its predecessor"),
            Self::WrongEpoch { expected, found } => {
                write!(f, "entry of epoch {found} in epoch {expected}")
            }
            Self::SequenceExhausted => f.write_str("sequence numbers exhausted"),
        }
    }
}

impl core::error::Error for Error {}

impl From<entry::Error> for Error {
    fn from(error: entry::Error) -> Self {
        Self::Entry(error)
    }
}

/// The point at which the next entry of a journal attaches.
///
/// A position is also what one party tells another about a journal: "it
/// stood here". Two positions of the same journal with the same `seq` are
/// equal unless the journal was forked or rewritten.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    /// The agent the journal belongs to.
    pub journal: AgentId,
    /// The sequence number of the next entry: the number of entries so far.
    pub seq: u64,
    /// The hash of the last entry, or [`GENESIS_PREV`] if there is none.
    pub prev: Digest,
    /// The current epoch.
    pub epoch: u64,
    /// The public key of the writer of the current epoch.
    pub writer: [u8; KEY_LEN],
}

impl Position {
    /// The position of an empty journal: the trust anchor from which a
    /// journal is verified.
    pub const fn genesis(journal: AgentId, writer: [u8; KEY_LEN], epoch: u64) -> Self {
        Self {
            journal,
            seq: 0,
            prev: GENESIS_PREV,
            epoch,
            writer,
        }
    }

    /// Checks that `bytes` is the signed entry that continues the journal
    /// at this position, and moves the position past it.
    ///
    /// The signature is verified against the current writer. After a lease
    /// transfer the position names the next writer and the next epoch, so
    /// nothing further signed by the previous writer is accepted.
    ///
    /// If the entry is rejected the position is unchanged.
    pub fn accept<'a>(&mut self, bytes: &'a [u8]) -> Result<Sealed<'a>, Error> {
        if bytes.len() > MAX_ENTRY_LEN {
            return Err(Error::TooLarge);
        }
        let sealed = Entry::open(bytes, &self.writer)?;
        let header = &sealed.entry.header;

        if header.journal != self.journal {
            return Err(Error::WrongJournal);
        }
        if header.seq != self.seq {
            return Err(Error::OutOfSequence {
                expected: self.seq,
                found: header.seq,
            });
        }
        if header.prev != self.prev {
            return Err(Error::BrokenLink);
        }
        if header.epoch != self.epoch {
            return Err(Error::WrongEpoch {
                expected: self.epoch,
                found: header.epoch,
            });
        }

        self.seq = self.seq.checked_add(1).ok_or(Error::SequenceExhausted)?;
        self.prev = sealed.digest;
        if let Body::LeaseTransfer { to, epoch } = sealed.entry.body {
            self.writer = to;
            self.epoch = epoch;
        }
        Ok(sealed)
    }
}
