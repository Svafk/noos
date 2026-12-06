//! Requests to the lease authority (`specification/ownership.md`, section
//! 3).
//!
//! A request is a signed object under [`CONTEXT_LEASE_REQUEST`]. Which key
//! must have signed it depends on the operation and on the lease record, so
//! the authority decodes the payload before it verifies the signature, only
//! to choose that key; see [`Request::parse`].

use pas_journal::cbor::{self, Decoder, Encoder};
use pas_journal::envelope::{self, KEY_LEN, Signer, Unverified};
use pas_model::{AgentId, Timestamp};

/// The context label for requests to the lease authority.
pub const CONTEXT_LEASE_REQUEST: &[u8] = b"pas.lease.request.v0";

/// The version of the request format this crate reads and writes.
pub const FORMAT_VERSION: u64 = 0;

/// The identifier a runtime instance chose for itself when it started.
pub type Instance = [u8; 16];

/// Why a request could not be encoded, or could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The signed object around the request was rejected, or could not be
    /// produced.
    Envelope(envelope::Error),
    /// The payload is not deterministic CBOR, or a field is of the wrong
    /// type.
    Encoding(cbor::Error),
    /// The payload does not have exactly the fields of a request.
    Fields,
    /// The request is of a format version this crate does not implement.
    Version(u64),
    /// The operation is not one of the defined operations.
    UnknownOperation(u64),
    /// A grant disposition is not one of the four defined.
    UnknownDisposition(u64),
    /// The output buffer is too small.
    BufferFull,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Envelope(error) => write!(f, "signed object: {error}"),
            Self::Encoding(error) => write!(f, "malformed request: {error}"),
            Self::Fields => f.write_str("fields outside the request schema"),
            Self::Version(version) => write!(f, "unsupported request version {version}"),
            Self::UnknownOperation(code) => write!(f, "unknown operation {code}"),
            Self::UnknownDisposition(code) => write!(f, "unknown grant disposition {code}"),
            Self::BufferFull => f.write_str("output buffer too small"),
        }
    }
}

impl core::error::Error for Error {}

impl From<envelope::Error> for Error {
    fn from(error: envelope::Error) -> Self {
        Self::Envelope(error)
    }
}

fn full(_: cbor::Error) -> Error {
    Error::BufferFull
}

/// What happens to a grant at a handover (DET-4): moving the state does not
/// by itself move authority, so every grant is accounted for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Disposition {
    /// The grant is carried to the destination unchanged.
    Carried,
    /// The grant is carried, narrowed.
    Narrowed,
    /// The grant ends at the handover.
    Ended,
    /// The grant is newly established at the destination.
    New,
}

impl Disposition {
    /// The code of the disposition in an encoded request.
    pub const fn code(self) -> u64 {
        match self {
            Disposition::Carried => 0,
            Disposition::Narrowed => 1,
            Disposition::Ended => 2,
            Disposition::New => 3,
        }
    }

    /// The disposition with the given code.
    pub const fn from_code(code: u64) -> Option<Disposition> {
        match code {
            0 => Some(Disposition::Carried),
            1 => Some(Disposition::Narrowed),
            2 => Some(Disposition::Ended),
            3 => Some(Disposition::New),
            _ => None,
        }
    }
}

/// The account of grants in a handover: pairs of a grant identifier
/// (PAS-0001) and its disposition. Two accounts are equal if they list the
/// same pairs in the same order, however they are held.
#[derive(Debug, Clone, Copy)]
pub enum Grants<'a> {
    /// The pairs, to be encoded.
    List(&'a [(u32, Disposition)]),
    /// The pairs as they were decoded: a checked CBOR array.
    Encoded(&'a [u8]),
}

impl Grants<'_> {
    /// The pairs, in order.
    pub fn iter(&self) -> impl Iterator<Item = (u32, Disposition)> + '_ {
        let (list, encoded) = match *self {
            Grants::List(list) => (list, None),
            Grants::Encoded(bytes) => (&[][..], Some(bytes)),
        };
        let mut decoder = encoded.map(|bytes| {
            let mut d = Decoder::new(bytes);
            // Checked when the request was decoded.
            let count = d.array().unwrap_or(0);
            (d, count)
        });
        let mut list = list.iter().copied();
        core::iter::from_fn(move || match &mut decoder {
            None => list.next(),
            Some((_, 0)) => None,
            Some((d, count)) => {
                *count -= 1;
                read_grant(d).ok()
            }
        })
    }

    fn write(&self, e: &mut Encoder<'_>) -> Result<(), Error> {
        match *self {
            Grants::Encoded(bytes) => e.raw(bytes).map_err(full),
            Grants::List(list) => {
                e.array(list.len() as u64).map_err(full)?;
                for (grant, disposition) in list {
                    e.array(2).map_err(full)?;
                    e.u64(u64::from(*grant)).map_err(full)?;
                    e.u64(disposition.code()).map_err(full)?;
                }
                Ok(())
            }
        }
    }
}

impl PartialEq for Grants<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}

/// Signed journal entries, in order: those the holder appended since the
/// authority's head.
#[derive(Debug, Clone, Copy)]
pub enum Entries<'a> {
    /// The entries, to be encoded.
    List(&'a [&'a [u8]]),
    /// The entries as they were decoded: a checked CBOR array of byte
    /// strings.
    Encoded(&'a [u8]),
}

impl<'a> Entries<'a> {
    /// The signed entries, in order.
    pub fn iter(&self) -> impl Iterator<Item = &'a [u8]> + 'a {
        let (list, encoded) = match *self {
            Entries::List(list) => (list, None),
            Entries::Encoded(bytes) => (&[][..], Some(bytes)),
        };
        let mut decoder = encoded.map(|bytes| {
            let mut d = Decoder::new(bytes);
            // Checked when the request was decoded.
            let count = d.array().unwrap_or(0);
            (d, count)
        });
        let mut list = list.iter().copied();
        core::iter::from_fn(move || match &mut decoder {
            None => list.next(),
            Some((_, 0)) => None,
            Some((d, count)) => {
                *count -= 1;
                d.bytes().ok()
            }
        })
    }

    /// The last entry, if any.
    pub fn last(&self) -> Option<&'a [u8]> {
        self.iter().last()
    }

    fn write(&self, e: &mut Encoder<'_>) -> Result<(), Error> {
        match *self {
            Entries::Encoded(bytes) => e.raw(bytes).map_err(full),
            Entries::List(list) => {
                e.array(list.len() as u64).map_err(full)?;
                for entry in list {
                    e.bytes(entry).map_err(full)?;
                }
                Ok(())
            }
        }
    }

    fn read(d: &mut Decoder<'a>) -> Result<Self, Error> {
        let encoded = d.skip().map_err(Error::Encoding)?;
        let mut check = Decoder::new(encoded);
        for _ in 0..check.array().map_err(Error::Encoding)? {
            check.bytes().map_err(Error::Encoding)?;
        }
        Ok(Entries::Encoded(encoded))
    }
}

impl PartialEq for Entries<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}

fn read_grant(d: &mut Decoder<'_>) -> Result<(u32, Disposition), Error> {
    if d.array().map_err(Error::Encoding)? != 2 {
        return Err(Error::Fields);
    }
    let grant = d.u64().map_err(Error::Encoding)?;
    let grant = u32::try_from(grant).map_err(|_| Error::Fields)?;
    let code = d.u64().map_err(Error::Encoding)?;
    let disposition = Disposition::from_code(code).ok_or(Error::UnknownDisposition(code))?;
    Ok((grant, disposition))
}

/// An operation on the lease record.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Operation<'a> {
    /// The holder reports the entries it appended since the authority's
    /// head and extends its lease (section 4.1).
    Renew {
        /// The holder's instance.
        instance: Instance,
        /// The entries since the authority's head, as signed; possibly
        /// none.
        entries: Entries<'a>,
    },
    /// The holder has fenced itself with a lease transfer and hands the
    /// lease over (section 4.2).
    BeginHandover {
        /// The holder's instance.
        instance: Instance,
        /// The entries since the authority's head, as signed, ending with
        /// the lease transfer.
        entries: Entries<'a>,
        /// The account of every grant of the state.
        grants: Grants<'a>,
    },
    /// An instance of the named writer takes the lease (section 4.1).
    Activate {
        /// The instance that takes the lease.
        instance: Instance,
    },
    /// The source of a handover that no instance took up continues
    /// (section 4.3).
    Abort {
        /// The source's instance.
        instance: Instance,
    },
    /// The principal moves the lease of an expired holder to a new writer
    /// (section 6.3).
    TakeOver {
        /// The public key of the new writer.
        writer: [u8; KEY_LEN],
        /// Until when an instance of the new writer may activate.
        deadline: Timestamp,
    },
    /// The holder registers a new agent forked from this one (section 8).
    Fork {
        /// The holder's instance.
        instance: Instance,
        /// The identifier of the new agent.
        agent: AgentId,
        /// The first writer of the new agent.
        writer: [u8; KEY_LEN],
        /// The principal of the new agent.
        principal: [u8; KEY_LEN],
    },
}

impl Operation<'_> {
    const fn code(&self) -> u64 {
        match self {
            Operation::Renew { .. } => 0,
            Operation::BeginHandover { .. } => 1,
            Operation::Activate { .. } => 2,
            Operation::Abort { .. } => 3,
            Operation::TakeOver { .. } => 4,
            Operation::Fork { .. } => 5,
        }
    }
}

/// A request to the lease authority.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Request<'a> {
    /// The agent whose lease the request is about.
    pub journal: AgentId,
    /// The epoch the requester believes is current.
    pub epoch: u64,
    /// The requester's clock.
    pub at: Timestamp,
    /// What is requested.
    pub operation: Operation<'a>,
}

impl<'a> Request<'a> {
    /// Encodes the request into `out` and returns the number of bytes
    /// written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Error> {
        let mut e = Encoder::new(out);
        e.map(5).map_err(full)?;
        e.u64(0).map_err(full)?;
        e.u64(FORMAT_VERSION).map_err(full)?;
        e.u64(1).map_err(full)?;
        e.bytes(&self.journal.0).map_err(full)?;
        e.u64(2).map_err(full)?;
        e.u64(self.epoch).map_err(full)?;
        e.u64(3).map_err(full)?;
        e.u64(self.at.0).map_err(full)?;
        e.u64(4).map_err(full)?;
        let code = self.operation.code();
        match self.operation {
            Operation::Renew { instance, entries } => {
                e.array(3).map_err(full)?;
                e.u64(code).map_err(full)?;
                e.bytes(&instance).map_err(full)?;
                entries.write(&mut e)?;
            }
            Operation::BeginHandover {
                instance,
                entries,
                grants,
            } => {
                e.array(4).map_err(full)?;
                e.u64(code).map_err(full)?;
                e.bytes(&instance).map_err(full)?;
                entries.write(&mut e)?;
                grants.write(&mut e)?;
            }
            Operation::Activate { instance } | Operation::Abort { instance } => {
                e.array(2).map_err(full)?;
                e.u64(code).map_err(full)?;
                e.bytes(&instance).map_err(full)?;
            }
            Operation::TakeOver { writer, deadline } => {
                e.array(3).map_err(full)?;
                e.u64(code).map_err(full)?;
                e.bytes(&writer).map_err(full)?;
                e.u64(deadline.0).map_err(full)?;
            }
            Operation::Fork {
                instance,
                agent,
                writer,
                principal,
            } => {
                e.array(5).map_err(full)?;
                e.u64(code).map_err(full)?;
                e.bytes(&instance).map_err(full)?;
                e.bytes(&agent.0).map_err(full)?;
                e.bytes(&writer).map_err(full)?;
                e.bytes(&principal).map_err(full)?;
            }
        }
        Ok(e.len())
    }

    /// Decodes a request from the payload of a signed object.
    pub fn decode(payload: &'a [u8]) -> Result<Self, Error> {
        cbor::validate(payload).map_err(Error::Encoding)?;
        let mut d = Decoder::new(payload);
        count(d.map(), 5)?;
        field(&mut d, 0)?;
        let version = d.u64().map_err(Error::Encoding)?;
        if version != FORMAT_VERSION {
            return Err(Error::Version(version));
        }
        field(&mut d, 1)?;
        let journal = AgentId(*d.bytes_exact().map_err(Error::Encoding)?);
        field(&mut d, 2)?;
        let epoch = d.u64().map_err(Error::Encoding)?;
        field(&mut d, 3)?;
        let at = Timestamp(d.u64().map_err(Error::Encoding)?);
        field(&mut d, 4)?;

        let length = d.array().map_err(Error::Encoding)?;
        let code = d.u64().map_err(Error::Encoding)?;
        let operation = match code {
            0 => {
                count(Ok(length), 3)?;
                let instance = *d.bytes_exact().map_err(Error::Encoding)?;
                let entries = Entries::read(&mut d)?;
                Operation::Renew { instance, entries }
            }
            1 => {
                count(Ok(length), 4)?;
                let instance = *d.bytes_exact().map_err(Error::Encoding)?;
                let entries = Entries::read(&mut d)?;
                let grants = d.skip().map_err(Error::Encoding)?;
                let mut check = Decoder::new(grants);
                for _ in 0..check.array().map_err(Error::Encoding)? {
                    read_grant(&mut check)?;
                }
                Operation::BeginHandover {
                    instance,
                    entries,
                    grants: Grants::Encoded(grants),
                }
            }
            2 | 3 => {
                count(Ok(length), 2)?;
                let instance = *d.bytes_exact().map_err(Error::Encoding)?;
                if code == 2 {
                    Operation::Activate { instance }
                } else {
                    Operation::Abort { instance }
                }
            }
            4 => {
                count(Ok(length), 3)?;
                let writer = *d.bytes_exact().map_err(Error::Encoding)?;
                let deadline = Timestamp(d.u64().map_err(Error::Encoding)?);
                Operation::TakeOver { writer, deadline }
            }
            5 => {
                count(Ok(length), 5)?;
                let instance = *d.bytes_exact().map_err(Error::Encoding)?;
                let agent = AgentId(*d.bytes_exact().map_err(Error::Encoding)?);
                let writer = *d.bytes_exact().map_err(Error::Encoding)?;
                let principal = *d.bytes_exact().map_err(Error::Encoding)?;
                Operation::Fork {
                    instance,
                    agent,
                    writer,
                    principal,
                }
            }
            other => return Err(Error::UnknownOperation(other)),
        };
        d.end().map_err(Error::Encoding)?;
        Ok(Self {
            journal,
            epoch,
            at,
            operation,
        })
    }

    /// Encodes the request, signs it, and writes the signed object to
    /// `out`. `scratch` holds the encoded request while it is signed.
    /// Returns the number of bytes written to `out`.
    pub fn seal<S: Signer + ?Sized>(
        &self,
        signer: &S,
        scratch: &mut [u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let length = self.encode(scratch)?;
        Ok(envelope::sign(
            signer,
            CONTEXT_LEASE_REQUEST,
            &scratch[..length],
            out,
        )?)
    }

    /// Parses a signed request without verifying its signature.
    ///
    /// The request returned is unauthenticated: it may be read only to
    /// choose the key to verify against, with [`Unverified::verify`] under
    /// [`CONTEXT_LEASE_REQUEST`], before anything is done with it.
    pub fn parse(bytes: &'a [u8]) -> Result<(Self, Unverified<'a>), Error> {
        let unverified = Unverified::parse(bytes)?;
        Ok((Self::decode(unverified.payload())?, unverified))
    }
}

fn count(found: Result<u64, cbor::Error>, expected: u64) -> Result<(), Error> {
    match found {
        Ok(found) if found == expected => Ok(()),
        Ok(_) => Err(Error::Fields),
        Err(error) => Err(Error::Encoding(error)),
    }
}

fn field(d: &mut Decoder<'_>, key: u64) -> Result<(), Error> {
    match d.u64() {
        Ok(found) if found == key => Ok(()),
        Ok(_) | Err(cbor::Error::UnexpectedType) => Err(Error::Fields),
        Err(error) => Err(Error::Encoding(error)),
    }
}
