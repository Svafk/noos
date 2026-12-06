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

use crate::certificate::{self, Certificate};
use crate::entry::{self, Body, Entry, GENESIS_PREV, Sealed};
use crate::envelope::{KEY_LEN, Unverified};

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
    /// A certified transfer was presented, but the position has no
    /// authority key to verify its certificate.
    NoAuthority,
    /// The certificate of a certified transfer is not a valid certificate
    /// of the authority.
    Certificate(certificate::Error),
    /// The certificate is for another journal or another point of it, or
    /// the certified transfer does not name the writer and the epoch the
    /// certificate names.
    CertificateMismatch,
    /// The certificate does not move the journal to a later epoch.
    StaleCertificate,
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
            Self::NoAuthority => f.write_str("certified transfer without an authority key"),
            Self::Certificate(error) => write!(f, "certificate: {error}"),
            Self::CertificateMismatch => {
                f.write_str("certificate does not match the transfer or the position")
            }
            Self::StaleCertificate => f.write_str("certificate to an epoch that is not later"),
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
///
/// Equality compares the point in the journal: `journal`, `seq`, `prev`,
/// `epoch` and `writer`. It ignores `authority`, which is the verifier's
/// configuration and not something the journal reached: a position read
/// from a package or learned from the authority equals the position a
/// verifier reaches with its own authority key.
#[derive(Debug, Clone, Copy)]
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
    /// The public key of the lease authority, whose certificates let a
    /// writer continue the journal after an abort or a takeover. Without
    /// it, no certified transfer is accepted.
    pub authority: Option<[u8; KEY_LEN]>,
}

impl PartialEq for Position {
    fn eq(&self, other: &Self) -> bool {
        self.journal == other.journal
            && self.seq == other.seq
            && self.prev == other.prev
            && self.epoch == other.epoch
            && self.writer == other.writer
    }
}

impl Eq for Position {}

impl Position {
    /// The position of an empty journal: the trust anchor from which a
    /// journal is verified. It has no authority key; see
    /// [`Position::with_authority`].
    pub const fn genesis(journal: AgentId, writer: [u8; KEY_LEN], epoch: u64) -> Self {
        Self {
            journal,
            seq: 0,
            prev: GENESIS_PREV,
            epoch,
            writer,
            authority: None,
        }
    }

    /// The same position, with `authority` as the key of the lease
    /// authority. Like the genesis position, the key is a trust anchor and
    /// comes from the verifier's configuration, never from a journal or a
    /// package.
    pub const fn with_authority(mut self, authority: [u8; KEY_LEN]) -> Self {
        self.authority = Some(authority);
        self
    }

    /// Checks that `bytes` is the signed entry that continues the journal
    /// at this position, and moves the position past it.
    ///
    /// The signature is verified against the current writer. After a lease
    /// transfer the position names the next writer and the next epoch, so
    /// nothing further signed by the previous writer is accepted.
    ///
    /// A certified transfer is the exception: it is verified against the
    /// writer its certificate names, once the certificate has been verified
    /// against the authority key and found to attach at this position.
    ///
    /// If the entry is rejected the position is unchanged.
    pub fn accept<'a>(&mut self, bytes: &'a [u8]) -> Result<Sealed<'a>, Error> {
        if bytes.len() > MAX_ENTRY_LEN {
            return Err(Error::TooLarge);
        }
        let (sealed, epoch) = match certificate_of(bytes) {
            Some(certificate) => self.open_certified(bytes, certificate)?,
            None => (Entry::open(bytes, &self.writer)?, self.epoch),
        };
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
        if header.epoch != epoch {
            return Err(Error::WrongEpoch {
                expected: epoch,
                found: header.epoch,
            });
        }

        self.seq = self.seq.checked_add(1).ok_or(Error::SequenceExhausted)?;
        self.prev = sealed.digest;
        if let Body::LeaseTransfer { to, epoch } | Body::CertifiedTransfer { to, epoch, .. } =
            sealed.entry.body
        {
            self.writer = to;
            self.epoch = epoch;
        }
        Ok(sealed)
    }

    /// Verifies a certified transfer, and returns it with the epoch it must
    /// be written in.
    fn open_certified<'a>(
        &self,
        bytes: &'a [u8],
        certificate: &[u8],
    ) -> Result<(Sealed<'a>, u64), Error> {
        let authority = self.authority.ok_or(Error::NoAuthority)?;
        let certificate = Certificate::open(certificate, &authority).map_err(Error::Certificate)?;
        if certificate.journal != self.journal
            || certificate.seq != self.seq
            || certificate.prev != self.prev
        {
            return Err(Error::CertificateMismatch);
        }
        if certificate.epoch <= self.epoch {
            return Err(Error::StaleCertificate);
        }
        let sealed = Entry::open(bytes, &certificate.writer)?;
        match sealed.entry.body {
            Body::CertifiedTransfer { to, epoch, .. }
                if to == certificate.writer && epoch == certificate.epoch => {}
            _ => return Err(Error::CertificateMismatch),
        }
        Ok((sealed, certificate.epoch))
    }
}

/// The certificate carried by `bytes`, if they are a certified transfer.
///
/// The payload is decoded before its signature is verified, only to find
/// the certificate, which names the key to verify the entry against.
/// Nothing else is taken from it. Bytes that do not decode are left to the
/// ordinary path, which rejects them.
fn certificate_of(bytes: &[u8]) -> Option<&[u8]> {
    let unverified = Unverified::parse(bytes).ok()?;
    match Entry::decode(unverified.payload()).ok()?.body {
        Body::CertifiedTransfer { certificate, .. } => Some(certificate),
        _ => None,
    }
}
