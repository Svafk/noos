//! The destination, before anything leaves (PAS-0003, section 3.1): the
//! destination statement, and the three checks the source makes at step 1.
//!
//! The statement is a signed object under
//! [`CONTEXT_DESTINATION_STATEMENT`], signed by the destination's signing
//! key, whose payload is:
//!
//! ```cddl
//! statement = {
//!   0 => 0,                  ; format version
//!   1 => destination,        ; the two keys, as in PAS-0002, section 5
//!   2 => digest,             ; SHA-256 of the policy the destination runs under
//!   3 => [* component],      ; what the destination runs; the runtime first
//!   4 => uint                ; issued at, milliseconds since 1970
//! }
//!
//! component = [name: tstr, version: tstr]
//! ```

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use pas_journal::cbor::{self, Decoder, Encoder};
use pas_journal::envelope::{self, KEY_LEN, Signer, Unverified};
use pas_model::{Digest, State, Timestamp};
use pas_package::Destination;

/// The context label a destination statement is signed under.
pub const CONTEXT_DESTINATION_STATEMENT: &[u8] = b"pas.migration.destination.v0";

/// The format version of the statement this crate reads and writes.
pub const FORMAT_VERSION: u64 = 0;

/// What a destination states about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    /// The destination's two keys.
    pub destination: Destination,
    /// The SHA-256 of the policy the destination runs under.
    pub policy: Digest,
    /// What the destination runs, as name and version; the runtime first.
    /// Not compared by a rule of this version.
    pub components: Vec<(String, String)>,
    /// When the destination issued the statement, by its clock.
    pub issued_at: Timestamp,
}

/// Why a statement could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Malformed {
    /// The signed object is not well formed, or does not verify against
    /// the key it was checked with.
    Envelope(envelope::Error),
    /// The payload is not the CBOR the statement's grammar allows: another
    /// format version, a member missing, out of order or unknown, or bytes
    /// after it.
    Payload,
    /// The output buffer is too small.
    BufferFull,
}

impl core::fmt::Display for Malformed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Envelope(error) => write!(f, "statement: {error}"),
            Self::Payload => f.write_str("statement payload is not a statement"),
            Self::BufferFull => f.write_str("statement does not fit the buffer"),
        }
    }
}

impl core::error::Error for Malformed {}

impl From<cbor::Error> for Malformed {
    fn from(_: cbor::Error) -> Self {
        Self::Payload
    }
}

impl Statement {
    /// The payload, as deterministic CBOR.
    pub fn encode(&self) -> Vec<u8> {
        let texts: usize = self
            .components
            .iter()
            .map(|(name, version)| name.len() + version.len() + 20)
            .sum();
        let mut buffer = vec![0u8; 160 + texts];
        let length = self
            .write(&mut buffer)
            .expect("the buffer is sized for the statement");
        buffer.truncate(length);
        buffer
    }

    fn write(&self, buffer: &mut [u8]) -> Result<usize, cbor::Error> {
        let mut e = Encoder::new(buffer);
        e.map(5)?;
        e.u64(0)?;
        e.u64(FORMAT_VERSION)?;
        e.u64(1)?;
        e.array(2)?;
        e.bytes(&self.destination.signing)?;
        e.bytes(&self.destination.encryption)?;
        e.u64(2)?;
        e.bytes(&self.policy.0)?;
        e.u64(3)?;
        e.array(self.components.len() as u64)?;
        for (name, version) in &self.components {
            e.array(2)?;
            e.str(name)?;
            e.str(version)?;
        }
        e.u64(4)?;
        e.u64(self.issued_at.0)?;
        Ok(e.len())
    }

    /// Signs the statement with the destination's signing key and writes
    /// the signed object to `out`; returns its length.
    pub fn sign<S: Signer + ?Sized>(&self, signer: &S, out: &mut [u8]) -> Result<usize, Malformed> {
        envelope::sign(signer, CONTEXT_DESTINATION_STATEMENT, &self.encode(), out).map_err(
            |error| match error {
                envelope::Error::BufferFull => Malformed::BufferFull,
                other => Malformed::Envelope(other),
            },
        )
    }

    /// Verifies `bytes` as a statement signed by `signing` and reads it.
    pub fn verify(bytes: &[u8], signing: &[u8; KEY_LEN]) -> Result<Self, Malformed> {
        let verified = Unverified::parse(bytes)
            .and_then(|unverified| unverified.verify(CONTEXT_DESTINATION_STATEMENT, signing))
            .map_err(Malformed::Envelope)?;
        Self::read(verified.payload())
    }

    fn read(payload: &[u8]) -> Result<Self, Malformed> {
        let mut d = Decoder::new(payload);
        if d.map()? != 5 {
            return Err(Malformed::Payload);
        }
        member(&mut d, 0)?;
        if d.u64()? != FORMAT_VERSION {
            return Err(Malformed::Payload);
        }
        member(&mut d, 1)?;
        if d.array()? != 2 {
            return Err(Malformed::Payload);
        }
        let destination = Destination {
            signing: *d.bytes_exact::<32>()?,
            encryption: *d.bytes_exact::<32>()?,
        };
        member(&mut d, 2)?;
        let policy = Digest(*d.bytes_exact::<32>()?);
        member(&mut d, 3)?;
        let count = d.array()?;
        let mut components = Vec::new();
        for _ in 0..count {
            if d.array()? != 2 {
                return Err(Malformed::Payload);
            }
            components.push((String::from(d.str()?), String::from(d.str()?)));
        }
        member(&mut d, 4)?;
        let issued_at = Timestamp(d.u64()?);
        d.end()?;
        Ok(Self {
            destination,
            policy,
            components,
            issued_at,
        })
    }
}

fn member(d: &mut Decoder<'_>, key: u64) -> Result<(), Malformed> {
    if d.u64()? == key {
        Ok(())
    } else {
        Err(Malformed::Payload)
    }
}

/// Why the source does not migrate to a destination. Each is one check of
/// PAS-0003, section 3.1, in the order they are made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Check 1: the destination's two keys are not those of an entry of the
    /// operator's list of allowed destinations (N-EXF-02).
    NotAllowed,
    /// Check 2: the source holds no statement for the destination.
    NoStatement,
    /// Check 2: the statement does not verify against the destination's
    /// signing key, or cannot be read.
    Statement(Malformed),
    /// Check 2: the statement names other keys than the list entry's.
    OtherKeys,
    /// Check 3: the destination runs under another policy than the one the
    /// state names (N-EXF-03).
    OtherPolicy,
}

impl Refused {
    /// A stable name for the reason, for an outcome line.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::NotAllowed => "not-allowed",
            Self::NoStatement => "no-statement",
            Self::Statement(_) => "statement",
            Self::OtherKeys => "other-keys",
            Self::OtherPolicy => "other-policy",
        }
    }
}

impl core::fmt::Display for Refused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotAllowed => {
                f.write_str("the destination is not in the list of allowed destinations")
            }
            Self::NoStatement => f.write_str("no statement of the destination"),
            Self::Statement(error) => write!(f, "{error}"),
            Self::OtherKeys => f.write_str("the statement names other keys"),
            Self::OtherPolicy => f.write_str("the destination runs under another policy"),
        }
    }
}

impl core::error::Error for Refused {}

/// The checks of step 1 (PAS-0003, section 3.1), in order; the first that
/// fails is returned. `allowed` is the operator's list, `to` the destination
/// the source would migrate to, `statement` the signed statement the source
/// holds for it, and `state` the agent's state. On success, the statement
/// read.
///
/// The source makes these checks before step 2, so a refusal leaves the
/// agent as it was.
pub fn admit(
    allowed: &[Destination],
    to: &Destination,
    statement: Option<&[u8]>,
    state: &State,
) -> Result<Statement, Refused> {
    let entry = allowed
        .iter()
        .find(|entry| *entry == to)
        .ok_or(Refused::NotAllowed)?;
    let statement = Statement::verify(statement.ok_or(Refused::NoStatement)?, &entry.signing)
        .map_err(Refused::Statement)?;
    if statement.destination != *entry {
        return Err(Refused::OtherKeys);
    }
    if statement.policy != state.trust.policy.digest {
        return Err(Refused::OtherPolicy);
    }
    Ok(statement)
}
