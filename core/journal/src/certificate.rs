//! Certificates of the lease authority.
//!
//! A certificate lets a writer that did not sign the preceding entry
//! continue a journal: after an abort, the source of a handover; after a
//! takeover, the writer the principal named. It is a signed object under
//! the context label [`CONTEXT_LEASE_CERTIFICATE`], signed by the lease
//! authority, and is carried in a certified transfer
//! ([`Body::CertifiedTransfer`](crate::entry::Body::CertifiedTransfer)).
//!
//! A certificate binds the exact point of the journal it attaches to: the
//! sequence number and the hash of the entry it follows. The rules under
//! which an authority issues one are in `specification/ownership.md`.

use pas_model::{AgentId, Digest};

use crate::cbor::{self, Decoder, Encoder};
use crate::envelope::{self, CONTEXT_LEASE_CERTIFICATE, KEY_LEN, Signer};

/// The version of the certificate format this crate reads and writes.
pub const FORMAT_VERSION: u64 = 0;

const FIELD_COUNT: u64 = 7;

/// Why a certificate could not be encoded or sealed, or why it was
/// rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The signed object around the certificate was rejected, or could not
    /// be produced.
    Envelope(envelope::Error),
    /// The payload is not deterministic CBOR, or a field is of the wrong
    /// type.
    Encoding(cbor::Error),
    /// The payload does not have exactly the fields of a certificate.
    Fields,
    /// The certificate is of a format version this crate does not
    /// implement.
    Version(u64),
    /// The reason is not one of the defined reasons.
    UnknownReason(u64),
    /// The writer is not a valid Ed25519 public key.
    InvalidWriter,
    /// The output buffer is too small.
    BufferFull,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Envelope(error) => write!(f, "signed object: {error}"),
            Self::Encoding(error) => write!(f, "malformed certificate: {error}"),
            Self::Fields => f.write_str("fields outside the certificate schema"),
            Self::Version(version) => write!(f, "unsupported certificate version {version}"),
            Self::UnknownReason(reason) => write!(f, "unknown certificate reason {reason}"),
            Self::InvalidWriter => f.write_str("certified writer is not a valid public key"),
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

/// Why the authority issued a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reason {
    /// A handover was cancelled before the destination took the lease; the
    /// source continues.
    Abort,
    /// The principal moved the lease after the holder's lease expired.
    Takeover,
}

impl Reason {
    /// The code of the reason in an encoded certificate.
    pub const fn code(self) -> u64 {
        match self {
            Reason::Abort => 0,
            Reason::Takeover => 1,
        }
    }

    /// The reason with the given code.
    pub const fn from_code(code: u64) -> Option<Reason> {
        match code {
            0 => Some(Reason::Abort),
            1 => Some(Reason::Takeover),
            _ => None,
        }
    }
}

/// A certificate: the authority's statement that `writer` continues the
/// journal `journal` at `seq`, after the entry with hash `prev`, in
/// `epoch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Certificate {
    /// The agent the journal belongs to.
    pub journal: AgentId,
    /// The sequence number of the certified transfer.
    pub seq: u64,
    /// The hash of the entry the certified transfer follows.
    pub prev: Digest,
    /// The epoch the certified writer writes in.
    pub epoch: u64,
    /// The public key of the certified writer.
    pub writer: [u8; KEY_LEN],
    /// Why the certificate was issued.
    pub reason: Reason,
}

impl Certificate {
    /// Encodes the certificate into `out` and returns the number of bytes
    /// written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Error> {
        if !envelope::valid_key(&self.writer) {
            return Err(Error::InvalidWriter);
        }
        let mut e = Encoder::new(out);
        e.map(FIELD_COUNT).map_err(full)?;
        e.u64(0).map_err(full)?;
        e.u64(FORMAT_VERSION).map_err(full)?;
        e.u64(1).map_err(full)?;
        e.bytes(&self.journal.0).map_err(full)?;
        e.u64(2).map_err(full)?;
        e.u64(self.seq).map_err(full)?;
        e.u64(3).map_err(full)?;
        e.bytes(&self.prev.0).map_err(full)?;
        e.u64(4).map_err(full)?;
        e.u64(self.epoch).map_err(full)?;
        e.u64(5).map_err(full)?;
        e.bytes(&self.writer).map_err(full)?;
        e.u64(6).map_err(full)?;
        e.u64(self.reason.code()).map_err(full)?;
        Ok(e.len())
    }

    /// Decodes a certificate from the payload of a signed object.
    pub fn decode(payload: &[u8]) -> Result<Self, Error> {
        cbor::validate(payload).map_err(Error::Encoding)?;
        let mut d = Decoder::new(payload);
        match d.map() {
            Ok(FIELD_COUNT) => {}
            Ok(_) => return Err(Error::Fields),
            Err(error) => return Err(Error::Encoding(error)),
        }
        field(&mut d, 0)?;
        let version = d.u64().map_err(Error::Encoding)?;
        if version != FORMAT_VERSION {
            return Err(Error::Version(version));
        }
        field(&mut d, 1)?;
        let journal = AgentId(*d.bytes_exact().map_err(Error::Encoding)?);
        field(&mut d, 2)?;
        let seq = d.u64().map_err(Error::Encoding)?;
        field(&mut d, 3)?;
        let prev = Digest(*d.bytes_exact().map_err(Error::Encoding)?);
        field(&mut d, 4)?;
        let epoch = d.u64().map_err(Error::Encoding)?;
        field(&mut d, 5)?;
        let writer = *d.bytes_exact().map_err(Error::Encoding)?;
        field(&mut d, 6)?;
        let code = d.u64().map_err(Error::Encoding)?;
        let reason = Reason::from_code(code).ok_or(Error::UnknownReason(code))?;
        d.end().map_err(Error::Encoding)?;
        if !envelope::valid_key(&writer) {
            return Err(Error::InvalidWriter);
        }
        Ok(Self {
            journal,
            seq,
            prev,
            epoch,
            writer,
            reason,
        })
    }

    /// Encodes the certificate, signs it as the authority `signer`, and
    /// writes the signed object to `out`.
    ///
    /// `scratch` holds the encoded certificate while it is signed. Returns
    /// the number of bytes written to `out`.
    pub fn seal<S: Signer + ?Sized>(
        &self,
        signer: &S,
        scratch: &mut [u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let length = self.encode(scratch)?;
        Ok(envelope::sign(
            signer,
            CONTEXT_LEASE_CERTIFICATE,
            &scratch[..length],
            out,
        )?)
    }

    /// Verifies a signed certificate against the key of the authority and
    /// decodes it.
    pub fn open(bytes: &[u8], authority: &[u8; KEY_LEN]) -> Result<Self, Error> {
        let verified = envelope::open(bytes, CONTEXT_LEASE_CERTIFICATE, authority)?;
        Self::decode(verified.payload())
    }
}

fn field(d: &mut Decoder<'_>, key: u64) -> Result<(), Error> {
    match d.u64() {
        Ok(found) if found == key => Ok(()),
        Ok(_) | Err(cbor::Error::UnexpectedType) => Err(Error::Fields),
        Err(error) => Err(Error::Encoding(error)),
    }
}
