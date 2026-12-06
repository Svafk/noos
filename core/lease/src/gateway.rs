//! Fencing at a gateway (`specification/ownership.md`, section 7).
//!
//! A gateway issues credentials or performs effects for an agent. Before it
//! does, it checks the fencing token: the epoch, presented with the
//! instance in a request signed by the writer of the epoch. It refuses a
//! request from any instance that does not hold the lease now, whatever
//! state or storage that instance holds.
//!
//! [`Gateway`] is the reference behaviour, with fixed capacity, for tests
//! and for gateways built on it.

use pas_journal::cbor::{self, Decoder, Encoder};
use pas_journal::envelope::{self, Signer, Unverified};
use pas_model::{AgentId, IdempotencyKey, Timestamp};

use crate::authority::Record;
use crate::request::Instance;

/// The context label for credential requests.
pub const CONTEXT_LEASE_CREDENTIAL: &[u8] = b"pas.lease.credential.v0";

/// The version of the credential request format.
pub const FORMAT_VERSION: u64 = 0;

/// Why a credential request could not be encoded or read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The signed object around the request was rejected, or could not be
    /// produced.
    Envelope(envelope::Error),
    /// The payload is not deterministic CBOR, or a field is of the wrong
    /// type.
    Encoding(cbor::Error),
    /// The payload does not have exactly the fields of a credential
    /// request.
    Fields,
    /// The request is of a format version this crate does not implement.
    Version(u64),
    /// The output buffer is too small.
    BufferFull,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Envelope(error) => write!(f, "signed object: {error}"),
            Self::Encoding(error) => write!(f, "malformed credential request: {error}"),
            Self::Fields => f.write_str("fields outside the credential request schema"),
            Self::Version(version) => write!(f, "unsupported version {version}"),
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

/// A request for a credential, or for an effect, carrying the fencing token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialRequest {
    /// The agent.
    pub journal: AgentId,
    /// The fencing token: the epoch of the requester's lease.
    pub epoch: u64,
    /// The requesting instance.
    pub instance: Instance,
    /// The effect the credential is for.
    pub key: IdempotencyKey,
    /// Random, so that the request cannot be presented twice.
    pub nonce: [u8; 16],
    /// The gateway the request is for, so that it cannot be presented to
    /// another.
    pub gateway: GatewayId,
}

/// The identifier of a gateway.
pub type GatewayId = [u8; 16];

impl CredentialRequest {
    /// Encodes the request into `out` and returns the number of bytes
    /// written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Error> {
        let mut e = Encoder::new(out);
        e.map(7).map_err(full)?;
        e.u64(0).map_err(full)?;
        e.u64(FORMAT_VERSION).map_err(full)?;
        e.u64(1).map_err(full)?;
        e.bytes(&self.journal.0).map_err(full)?;
        e.u64(2).map_err(full)?;
        e.u64(self.epoch).map_err(full)?;
        e.u64(3).map_err(full)?;
        e.bytes(&self.instance).map_err(full)?;
        e.u64(4).map_err(full)?;
        e.bytes(&self.key.0).map_err(full)?;
        e.u64(5).map_err(full)?;
        e.bytes(&self.nonce).map_err(full)?;
        e.u64(6).map_err(full)?;
        e.bytes(&self.gateway).map_err(full)?;
        Ok(e.len())
    }

    /// Decodes a request from the payload of a signed object.
    pub fn decode(payload: &[u8]) -> Result<Self, Error> {
        cbor::validate(payload).map_err(Error::Encoding)?;
        let mut d = Decoder::new(payload);
        match d.map() {
            Ok(7) => {}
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
        let epoch = d.u64().map_err(Error::Encoding)?;
        field(&mut d, 3)?;
        let instance = *d.bytes_exact().map_err(Error::Encoding)?;
        field(&mut d, 4)?;
        let key = IdempotencyKey(*d.bytes_exact().map_err(Error::Encoding)?);
        field(&mut d, 5)?;
        let nonce = *d.bytes_exact().map_err(Error::Encoding)?;
        field(&mut d, 6)?;
        let gateway = *d.bytes_exact().map_err(Error::Encoding)?;
        d.end().map_err(Error::Encoding)?;
        Ok(Self {
            journal,
            epoch,
            instance,
            key,
            nonce,
            gateway,
        })
    }

    /// Encodes the request, signs it as the writer, and writes the signed
    /// object to `out`. Returns the number of bytes written to `out`.
    pub fn seal<S: Signer + ?Sized>(&self, signer: &S, out: &mut [u8]) -> Result<usize, Error> {
        let mut scratch = [0u8; 128];
        let length = self.encode(&mut scratch)?;
        Ok(envelope::sign(
            signer,
            CONTEXT_LEASE_CREDENTIAL,
            &scratch[..length],
            out,
        )?)
    }
}

fn field(d: &mut Decoder<'_>, key: u64) -> Result<(), Error> {
    match d.u64() {
        Ok(found) if found == key => Ok(()),
        Ok(_) | Err(cbor::Error::UnexpectedType) => Err(Error::Fields),
        Err(error) => Err(Error::Encoding(error)),
    }
}

/// Why a gateway refused a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denial {
    /// The request is not a well-formed signed credential request.
    Request(Error),
    /// The authority knows no such agent.
    UnknownAgent,
    /// The epoch is lower than one the gateway has seen for the agent, or
    /// than the authority's.
    Stale {
        /// The highest epoch known.
        current: u64,
    },
    /// The requesting instance does not hold the lease now: no instance
    /// does, another one does, or the lease has expired.
    NotHolder,
    /// The request is not signed by the writer of the epoch.
    Signature(envelope::Error),
    /// The request was presented before.
    Replayed,
    /// The request is for another gateway.
    OtherGateway,
    /// The gateway cannot remember another request in this epoch, and so
    /// refuses rather than risk accepting a replay.
    Full,
}

impl core::fmt::Display for Denial {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Request(error) => write!(f, "request: {error}"),
            Self::UnknownAgent => f.write_str("unknown agent"),
            Self::Stale { current } => write!(f, "stale epoch; the current epoch is {current}"),
            Self::NotHolder => f.write_str("requester does not hold the lease"),
            Self::Signature(error) => write!(f, "signature: {error}"),
            Self::Replayed => f.write_str("request presented before"),
            Self::OtherGateway => f.write_str("request for another gateway"),
            Self::Full => f.write_str("no room to remember the request"),
        }
    }
}

impl core::error::Error for Denial {}

#[derive(Debug, Clone, Copy)]
struct Seen<const NONCES: usize> {
    journal: AgentId,
    highest: u64,
    nonces: [[u8; 16]; NONCES],
    count: usize,
}

/// A gateway that checks the fencing token, for up to `AGENTS` agents and
/// `NONCES` requests per agent and epoch.
#[derive(Debug, Clone)]
pub struct Gateway<const AGENTS: usize, const NONCES: usize> {
    id: GatewayId,
    seen: [Option<Seen<NONCES>>; AGENTS],
}

impl<const AGENTS: usize, const NONCES: usize> Gateway<AGENTS, NONCES> {
    /// A gateway with the identifier `id` that has seen nothing.
    pub const fn new(id: GatewayId) -> Self {
        Self {
            id,
            seen: [None; AGENTS],
        }
    }

    /// The gateway's identifier.
    pub const fn id(&self) -> GatewayId {
        self.id
    }

    /// The highest epoch the gateway has seen for `journal`.
    pub fn highest(&self, journal: &AgentId) -> Option<u64> {
        self.seen
            .iter()
            .flatten()
            .find(|seen| seen.journal == *journal)
            .map(|seen| seen.highest)
    }

    /// Checks a signed credential request against `record`, the authority's
    /// record of the agent as read at `now`, and remembers it if it is
    /// admitted. Returns the request.
    ///
    /// The request is admitted only if it is for this gateway, its epoch is
    /// not lower than any the
    /// gateway has seen, the record is active with this epoch and instance
    /// and has not expired, the request is signed by the writer of the
    /// epoch, and its nonce is new in the epoch.
    pub fn admit(
        &mut self,
        bytes: &[u8],
        record: Option<&Record>,
        now: Timestamp,
    ) -> Result<CredentialRequest, Denial> {
        let unverified = Unverified::parse(bytes).map_err(|error| Denial::Request(error.into()))?;
        let request = CredentialRequest::decode(unverified.payload()).map_err(Denial::Request)?;
        if request.gateway != self.id {
            return Err(Denial::OtherGateway);
        }
        let record = record
            .filter(|record| record.journal() == request.journal)
            .ok_or(Denial::UnknownAgent)?;

        let highest = self
            .highest(&request.journal)
            .unwrap_or(0)
            .max(record.epoch);
        if request.epoch < highest {
            return Err(Denial::Stale { current: highest });
        }
        if request.epoch != record.epoch || !record.is_held_by(&request.instance, now) {
            return Err(Denial::NotHolder);
        }
        unverified
            .verify(CONTEXT_LEASE_CREDENTIAL, &record.writer)
            .map_err(Denial::Signature)?;

        let index = match self
            .seen
            .iter()
            .position(|seen| seen.is_some_and(|seen| seen.journal == request.journal))
        {
            Some(index) => index,
            None => {
                let index = self
                    .seen
                    .iter()
                    .position(Option::is_none)
                    .ok_or(Denial::Full)?;
                self.seen[index] = Some(Seen {
                    journal: request.journal,
                    highest: request.epoch,
                    nonces: [[0; 16]; NONCES],
                    count: 0,
                });
                index
            }
        };
        let Some(seen) = &mut self.seen[index] else {
            return Err(Denial::Full);
        };
        if request.epoch > seen.highest {
            seen.highest = request.epoch;
            seen.count = 0;
        }
        if seen.nonces[..seen.count].contains(&request.nonce) {
            return Err(Denial::Replayed);
        }
        if seen.count == NONCES {
            return Err(Denial::Full);
        }
        seen.nonces[seen.count] = request.nonce;
        seen.count += 1;
        Ok(request)
    }
}
