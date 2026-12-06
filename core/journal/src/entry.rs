//! Journal entries: the common header and the eight kinds of body.
//!
//! An entry is the payload of a signed object (see [`crate::envelope`]). It
//! is a map with a closed set of fields, specified in
//! `specification/journal.md`, section 4:
//!
//! ```text
//! entry = {
//!   0: 0,              ; format version
//!   1: bstr .size 32,  ; journal: the agent the journal belongs to
//!   2: uint,           ; seq: position in the journal, from 0
//!   3: bstr .size 32,  ; prev: hash of the preceding signed entry
//!   4: uint,           ; epoch: the ownership epoch it was written in
//!   5: uint,           ; at: the writer's clock, milliseconds since 1970
//!   6: uint,           ; kind
//!   7: body            ; determined by kind
//! }
//! ```
//!
//! The journal frames the content that the state model defines (a message,
//! a tool call, a tool result, a memory fact, a grant) without decoding it:
//! such content is carried as one deterministically encoded data item and
//! is checked against the model's schema by the layer that uses it. What
//! the journal itself must be able to act on is in the frame: the
//! idempotency key and effect class of an intent, the intent a result
//! answers, the next writer of a lease transfer, the digest of a
//! checkpoint.
//!
//! Decoding is strict. A payload with a missing or additional field, an
//! unknown kind or effect class, or any encoding that [`Entry::encode`]
//! would not produce is rejected.

use pas_model::{AgentId, Digest, EffectClass, IdempotencyKey, Timestamp};

use crate::cbor::{self, Decoder, Encoder};
use crate::envelope::{self, CONTEXT_JOURNAL_ENTRY, DIGEST_LEN, KEY_LEN, Signer};

/// The version of the entry format this crate reads and writes.
pub const FORMAT_VERSION: u64 = 0;

/// The `prev` of the first entry of a journal.
pub const GENESIS_PREV: Digest = Digest([0; DIGEST_LEN]);

const FIELD_COUNT: u64 = 8;

/// Why an entry could not be encoded or sealed, or why it was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The signed object around the entry was rejected, or could not be
    /// produced.
    Envelope(envelope::Error),
    /// The payload is not deterministic CBOR, or a field is of the wrong
    /// type.
    Encoding(cbor::Error),
    /// The payload does not have exactly the fields of an entry, or a body
    /// does not have exactly the fields of its kind.
    Fields,
    /// The entry is of a format version this crate does not implement.
    Version(u64),
    /// The kind is not one of the eight defined kinds.
    UnknownKind(u64),
    /// The effect class of an action intent is not a defined class.
    UnknownEffectClass(u64),
    /// Content given to [`Entry::encode`] is not one deterministically
    /// encoded data item.
    Content(cbor::Error),
    /// The first entry has a `prev`, or a later entry has none.
    Genesis,
    /// An action result names an intent that does not precede it.
    ResultBeforeIntent,
    /// A lease transfer does not move to a later epoch.
    EpochNotAdvanced,
    /// A certified transfer is not written in the epoch it moves to.
    CertifiedEpoch,
    /// The next writer of a lease transfer is not a valid Ed25519 public
    /// key.
    InvalidWriter,
    /// The output buffer is too small.
    BufferFull,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Envelope(error) => write!(f, "signed object: {error}"),
            Self::Encoding(error) => write!(f, "malformed entry: {error}"),
            Self::Fields => f.write_str("fields outside the entry schema"),
            Self::Version(version) => write!(f, "unsupported format version {version}"),
            Self::UnknownKind(kind) => write!(f, "unknown entry kind {kind}"),
            Self::UnknownEffectClass(class) => write!(f, "unknown effect class {class}"),
            Self::Content(error) => write!(f, "content is not deterministic: {error}"),
            Self::Genesis => f.write_str("prev does not match the position in the journal"),
            Self::ResultBeforeIntent => f.write_str("result does not follow its intent"),
            Self::EpochNotAdvanced => f.write_str("lease transfer to an epoch that is not later"),
            Self::CertifiedEpoch => {
                f.write_str("certified transfer not written in the epoch it moves to")
            }
            Self::InvalidWriter => f.write_str("next writer is not a valid public key"),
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

/// Maps an error of the encoder, which can only be a full buffer.
fn full(_: cbor::Error) -> Error {
    Error::BufferFull
}

/// The kind of a journal entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A message of the conversation.
    Message,
    /// The intent to call a tool, written before the call is made.
    ActionIntent,
    /// The result of a tool call, written after it returned.
    ActionResult,
    /// A fact added to, or retracted from, the agent's memory.
    MemoryFact,
    /// A grant of authority to the agent, or its revocation.
    Grant,
    /// The handover of the journal to another writer.
    LeaseTransfer,
    /// A checkpoint: the digest of the state as of this entry.
    Checkpoint,
    /// The declaration of the model schema that later entries follow.
    SchemaDeclaration,
}

impl Kind {
    /// All kinds, in the order of their codes.
    pub const ALL: [Kind; 8] = [
        Kind::Message,
        Kind::ActionIntent,
        Kind::ActionResult,
        Kind::MemoryFact,
        Kind::Grant,
        Kind::LeaseTransfer,
        Kind::Checkpoint,
        Kind::SchemaDeclaration,
    ];

    /// The code of the kind in an encoded entry.
    pub const fn code(self) -> u64 {
        match self {
            Kind::Message => 0,
            Kind::ActionIntent => 1,
            Kind::ActionResult => 2,
            Kind::MemoryFact => 3,
            Kind::Grant => 4,
            Kind::LeaseTransfer => 5,
            Kind::Checkpoint => 6,
            Kind::SchemaDeclaration => 7,
        }
    }

    /// The kind with the given code.
    pub const fn from_code(code: u64) -> Option<Kind> {
        Some(match code {
            0 => Kind::Message,
            1 => Kind::ActionIntent,
            2 => Kind::ActionResult,
            3 => Kind::MemoryFact,
            4 => Kind::Grant,
            5 => Kind::LeaseTransfer,
            6 => Kind::Checkpoint,
            7 => Kind::SchemaDeclaration,
            _ => return None,
        })
    }
}

/// The fields every entry has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// The agent the journal belongs to.
    pub journal: AgentId,
    /// The position of the entry in the journal, starting at 0.
    pub seq: u64,
    /// The hash of the preceding signed entry, or [`GENESIS_PREV`] for the
    /// first entry.
    pub prev: Digest,
    /// The ownership epoch the entry was written in.
    pub epoch: u64,
    /// The writer's clock when the entry was written. It orders nothing;
    /// the order of a journal is its sequence.
    pub at: Timestamp,
}

/// The body of an entry.
///
/// A `&[u8]` field holds content defined by the state model, as one
/// deterministically encoded data item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Body<'a> {
    /// A message of the conversation.
    Message(&'a [u8]),
    /// The intent to call a tool. It is written, and made durable, before
    /// the call is made.
    ActionIntent {
        /// The key under which the effect is attempted. A retry of the same
        /// effect carries the same key.
        key: IdempotencyKey,
        /// The declared retry behaviour of the tool.
        class: EffectClass,
        /// The tool call.
        call: &'a [u8],
    },
    /// The result of a tool call.
    ActionResult {
        /// The key of the intent this result answers.
        key: IdempotencyKey,
        /// The sequence number of that intent.
        intent: u64,
        /// The hash of the signed bytes of that intent. It lets a verifier
        /// check the pairing from the stored bytes alone.
        intent_digest: Digest,
        /// What the tool returned.
        result: &'a [u8],
    },
    /// A fact added to, or retracted from, the agent's memory.
    MemoryFact(&'a [u8]),
    /// A grant of authority, or its revocation.
    Grant(&'a [u8]),
    /// The handover of the journal to another writer. It is the last entry
    /// its writer signs.
    LeaseTransfer {
        /// The public key of the next writer.
        to: [u8; KEY_LEN],
        /// The epoch the next writer writes in.
        epoch: u64,
    },
    /// A lease transfer that the lease authority certifies, after an abort
    /// or a takeover. It is of kind [`Kind::LeaseTransfer`], is signed by
    /// the next writer and is written in the next epoch.
    CertifiedTransfer {
        /// The public key of the next writer, which signs this entry.
        to: [u8; KEY_LEN],
        /// The epoch the next writer writes in, which is the epoch of this
        /// entry.
        epoch: u64,
        /// The signed bytes of the certificate
        /// ([`Certificate`](crate::certificate::Certificate)).
        certificate: &'a [u8],
    },
    /// A checkpoint.
    Checkpoint {
        /// The digest of the encoded state as of this entry.
        state: Digest,
    },
    /// The declaration of the model schema that later entries follow.
    SchemaDeclaration {
        /// The schema version of the state model.
        model: u64,
    },
}

impl Body<'_> {
    /// The kind of entry this body belongs to.
    pub const fn kind(&self) -> Kind {
        match self {
            Body::Message(_) => Kind::Message,
            Body::ActionIntent { .. } => Kind::ActionIntent,
            Body::ActionResult { .. } => Kind::ActionResult,
            Body::MemoryFact(_) => Kind::MemoryFact,
            Body::Grant(_) => Kind::Grant,
            Body::LeaseTransfer { .. } | Body::CertifiedTransfer { .. } => Kind::LeaseTransfer,
            Body::Checkpoint { .. } => Kind::Checkpoint,
            Body::SchemaDeclaration { .. } => Kind::SchemaDeclaration,
        }
    }
}

/// A journal entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry<'a> {
    /// The fields every entry has.
    pub header: Header,
    /// The body.
    pub body: Body<'a>,
}

impl<'a> Entry<'a> {
    /// The kind of the entry.
    pub const fn kind(&self) -> Kind {
        self.body.kind()
    }

    /// Checks the rules that an entry must satisfy on its own.
    fn check(&self) -> Result<(), Error> {
        if (self.header.seq == 0) != (self.header.prev == GENESIS_PREV) {
            return Err(Error::Genesis);
        }
        match self.body {
            Body::ActionResult { intent, .. } if intent >= self.header.seq => {
                Err(Error::ResultBeforeIntent)
            }
            Body::LeaseTransfer { to, epoch } => {
                if epoch <= self.header.epoch {
                    Err(Error::EpochNotAdvanced)
                } else if !envelope::valid_key(&to) {
                    Err(Error::InvalidWriter)
                } else {
                    Ok(())
                }
            }
            Body::CertifiedTransfer { to, epoch, .. } => {
                if epoch != self.header.epoch {
                    Err(Error::CertifiedEpoch)
                } else if !envelope::valid_key(&to) {
                    Err(Error::InvalidWriter)
                } else {
                    Ok(())
                }
            }
            _ => Ok(()),
        }
    }

    /// Encodes the entry into `out` and returns the number of bytes
    /// written.
    ///
    /// An entry that [`Entry::decode`] would reject is not encoded.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Error> {
        self.check()?;
        let mut e = Encoder::new(out);
        self.write(&mut e)?;
        Ok(e.len())
    }

    fn write(&self, e: &mut Encoder<'_>) -> Result<(), Error> {
        let header = &self.header;
        e.map(FIELD_COUNT).map_err(full)?;
        e.u64(0).map_err(full)?;
        e.u64(FORMAT_VERSION).map_err(full)?;
        e.u64(1).map_err(full)?;
        e.bytes(&header.journal.0).map_err(full)?;
        e.u64(2).map_err(full)?;
        e.u64(header.seq).map_err(full)?;
        e.u64(3).map_err(full)?;
        e.bytes(&header.prev.0).map_err(full)?;
        e.u64(4).map_err(full)?;
        e.u64(header.epoch).map_err(full)?;
        e.u64(5).map_err(full)?;
        e.u64(header.at.0).map_err(full)?;
        e.u64(6).map_err(full)?;
        e.u64(self.kind().code()).map_err(full)?;
        e.u64(7).map_err(full)?;

        match self.body {
            Body::Message(content) | Body::MemoryFact(content) | Body::Grant(content) => {
                write_content(e, content)
            }
            Body::ActionIntent { key, class, call } => {
                e.map(3).map_err(full)?;
                e.u64(0).map_err(full)?;
                e.bytes(&key.0).map_err(full)?;
                e.u64(1).map_err(full)?;
                e.u64(u64::from(class.code())).map_err(full)?;
                e.u64(2).map_err(full)?;
                write_content(e, call)
            }
            Body::ActionResult {
                key,
                intent,
                intent_digest,
                result,
            } => {
                e.map(4).map_err(full)?;
                e.u64(0).map_err(full)?;
                e.bytes(&key.0).map_err(full)?;
                e.u64(1).map_err(full)?;
                e.u64(intent).map_err(full)?;
                e.u64(2).map_err(full)?;
                e.bytes(&intent_digest.0).map_err(full)?;
                e.u64(3).map_err(full)?;
                write_content(e, result)
            }
            Body::LeaseTransfer { to, epoch } => {
                e.map(2).map_err(full)?;
                e.u64(0).map_err(full)?;
                e.bytes(&to).map_err(full)?;
                e.u64(1).map_err(full)?;
                e.u64(epoch).map_err(full)
            }
            Body::CertifiedTransfer {
                to,
                epoch,
                certificate,
            } => {
                e.map(3).map_err(full)?;
                e.u64(0).map_err(full)?;
                e.bytes(&to).map_err(full)?;
                e.u64(1).map_err(full)?;
                e.u64(epoch).map_err(full)?;
                e.u64(2).map_err(full)?;
                e.bytes(certificate).map_err(full)
            }
            Body::Checkpoint { state } => {
                e.map(1).map_err(full)?;
                e.u64(0).map_err(full)?;
                e.bytes(&state.0).map_err(full)
            }
            Body::SchemaDeclaration { model } => {
                e.map(1).map_err(full)?;
                e.u64(0).map_err(full)?;
                e.u64(model).map_err(full)
            }
        }
    }

    /// Decodes an entry from the payload of a signed object.
    ///
    /// The payload is checked to be deterministic CBOR and to have exactly
    /// the fields of an entry of its kind.
    pub fn decode(payload: &'a [u8]) -> Result<Self, Error> {
        cbor::validate(payload).map_err(Error::Encoding)?;
        let mut d = Decoder::new(payload);

        fields(&mut d, FIELD_COUNT)?;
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
        let at = Timestamp(d.u64().map_err(Error::Encoding)?);
        field(&mut d, 6)?;
        let code = d.u64().map_err(Error::Encoding)?;
        let kind = Kind::from_code(code).ok_or(Error::UnknownKind(code))?;
        field(&mut d, 7)?;

        let body = match kind {
            Kind::Message => Body::Message(d.skip().map_err(Error::Encoding)?),
            Kind::MemoryFact => Body::MemoryFact(d.skip().map_err(Error::Encoding)?),
            Kind::Grant => Body::Grant(d.skip().map_err(Error::Encoding)?),
            Kind::ActionIntent => {
                fields(&mut d, 3)?;
                field(&mut d, 0)?;
                let key = IdempotencyKey(*d.bytes_exact().map_err(Error::Encoding)?);
                field(&mut d, 1)?;
                let code = d.u64().map_err(Error::Encoding)?;
                let class = u8::try_from(code)
                    .ok()
                    .and_then(EffectClass::from_code)
                    .ok_or(Error::UnknownEffectClass(code))?;
                field(&mut d, 2)?;
                let call = d.skip().map_err(Error::Encoding)?;
                Body::ActionIntent { key, class, call }
            }
            Kind::ActionResult => {
                fields(&mut d, 4)?;
                field(&mut d, 0)?;
                let key = IdempotencyKey(*d.bytes_exact().map_err(Error::Encoding)?);
                field(&mut d, 1)?;
                let intent = d.u64().map_err(Error::Encoding)?;
                field(&mut d, 2)?;
                let intent_digest = Digest(*d.bytes_exact().map_err(Error::Encoding)?);
                field(&mut d, 3)?;
                let result = d.skip().map_err(Error::Encoding)?;
                Body::ActionResult {
                    key,
                    intent,
                    intent_digest,
                    result,
                }
            }
            Kind::LeaseTransfer => {
                let count = match d.map() {
                    Ok(count @ (2 | 3)) => count,
                    Ok(_) => return Err(Error::Fields),
                    Err(error) => return Err(Error::Encoding(error)),
                };
                field(&mut d, 0)?;
                let to = *d.bytes_exact().map_err(Error::Encoding)?;
                field(&mut d, 1)?;
                let epoch = d.u64().map_err(Error::Encoding)?;
                if count == 3 {
                    field(&mut d, 2)?;
                    let certificate = d.bytes().map_err(Error::Encoding)?;
                    Body::CertifiedTransfer {
                        to,
                        epoch,
                        certificate,
                    }
                } else {
                    Body::LeaseTransfer { to, epoch }
                }
            }
            Kind::Checkpoint => {
                fields(&mut d, 1)?;
                field(&mut d, 0)?;
                let state = Digest(*d.bytes_exact().map_err(Error::Encoding)?);
                Body::Checkpoint { state }
            }
            Kind::SchemaDeclaration => {
                fields(&mut d, 1)?;
                field(&mut d, 0)?;
                let model = d.u64().map_err(Error::Encoding)?;
                Body::SchemaDeclaration { model }
            }
        };
        d.end().map_err(Error::Encoding)?;

        let entry = Entry {
            header: Header {
                journal,
                seq,
                prev,
                epoch,
                at,
            },
            body,
        };
        entry.check()?;
        Ok(entry)
    }

    /// Encodes the entry, signs it, and writes the signed object to `out`.
    ///
    /// `scratch` holds the encoded entry while it is signed and must be
    /// large enough for it. Returns the number of bytes written to `out`.
    pub fn seal<S: Signer + ?Sized>(
        &self,
        signer: &S,
        scratch: &mut [u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let length = self.encode(scratch)?;
        Ok(envelope::sign(
            signer,
            CONTEXT_JOURNAL_ENTRY,
            &scratch[..length],
            out,
        )?)
    }

    /// Decodes a signed entry whose bytes are vouched for by their hash
    /// instead of by a check of the signature.
    ///
    /// `digest` must come from a verified entry: the `prev` of the entry
    /// that follows, or the `intent_digest` of a result. The signature is
    /// not verified again.
    pub fn open_by_digest(bytes: &'a [u8], digest: &Digest) -> Result<Sealed<'a>, Error> {
        let verified = envelope::Unverified::parse(bytes)?.verify_by_digest(&digest.0)?;
        Ok(Sealed {
            entry: Entry::decode(verified.payload())?,
            digest: *digest,
            writer: *verified.signer(),
            bytes,
        })
    }

    /// Verifies a signed entry against the key of its expected writer and
    /// decodes it.
    pub fn open(bytes: &'a [u8], writer: &[u8; KEY_LEN]) -> Result<Sealed<'a>, Error> {
        let verified = envelope::open(bytes, CONTEXT_JOURNAL_ENTRY, writer)?;
        Ok(Sealed {
            entry: Entry::decode(verified.payload())?,
            digest: Digest(verified.digest()),
            writer: *verified.signer(),
            bytes,
        })
    }
}

/// A signed entry that has been verified and decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sealed<'a> {
    /// The entry.
    pub entry: Entry<'a>,
    /// The hash of the signed bytes: the `prev` of the entry that follows.
    pub digest: Digest,
    /// The public key that signed the entry.
    pub writer: [u8; KEY_LEN],
    /// The signed bytes, as they are stored and forwarded.
    pub bytes: &'a [u8],
}

/// Writes content defined by the state model, after checking that it is one
/// deterministically encoded data item.
fn write_content(e: &mut Encoder<'_>, content: &[u8]) -> Result<(), Error> {
    cbor::validate(content).map_err(Error::Content)?;
    e.raw(content).map_err(full)
}

/// Reads the head of a map that must have exactly `count` fields.
fn fields(d: &mut Decoder<'_>, count: u64) -> Result<(), Error> {
    match d.map() {
        Ok(found) if found == count => Ok(()),
        Ok(_) => Err(Error::Fields),
        Err(error) => Err(Error::Encoding(error)),
    }
}

/// Reads a map key that must be the integer `key`.
fn field(d: &mut Decoder<'_>, key: u64) -> Result<(), Error> {
    match d.u64() {
        Ok(found) if found == key => Ok(()),
        Ok(_) | Err(cbor::Error::UnexpectedType) => Err(Error::Fields),
        Err(error) => Err(Error::Encoding(error)),
    }
}
