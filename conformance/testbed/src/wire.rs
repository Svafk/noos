//! The frames between a node and the testbed.
//!
//! Each frame is a four-byte big-endian length followed by one deterministic
//! CBOR item. A node sends a [`Call`] and reads exactly one [`Reply`]. The
//! encoding belongs to this test world; it is not part of PAS.
//!
//! ```cddl
//! call  = [0]                                  ; the time now
//!       / [1, request: bstr]                   ; a signed lease request
//!       / [2, agent: bstr .size 32]            ; the lease record
//!       / [3, credential: bstr, call: bstr]    ; an ERP call: a signed
//!                                              ; credential request and a
//!                                              ; ToolCall of the state model
//!       / [4, key: bstr .size 16]              ; an ERP lookup by key
//!       / [5, step: uint, call: bstr .size 32] ; an approval of a call
//!       / [6, capability: tstr]                ; what the environment
//!                                              ; offers under a capability
//!       / [7, step: uint, facts: [* uint]]     ; a question to the model, with
//!                                              ; the ids of the facts it is given
//!       / [8, agent: bstr .size 32]            ; the account of grants of the
//!                                              ; handover that began the epoch
//!
//! reply = [0, now: uint]
//!       / [1, outcome]                         ; the lease request was accepted
//!       / [2, refusal: uint, ? current: uint]  ; it was refused
//!       / [3, record / null]
//!       / [4, result: bstr]                    ; a Value of the state model
//!       / [5, failure: uint, ? denial: uint, ? current: uint]
//!       / [5, 5, error: tstr]                  ; the tool answered with an error
//!       / [6, result: bstr / null]
//!       / [7, 0] / [7, 1 / 2, approver: tstr]  ; pending, granted, denied
//!       / [8, grant: bstr / null]              ; a Grant of the state model
//!       / [9]                                  ; the model has nothing to say
//!       / [9, text: tstr, fact: tstr / null, proposal: bstr / null]
//!       / [10, [* [grant: uint, disposition: uint]] / null]
//!                                              ; the account, as the source
//!                                              ; sent it; null if none is kept
//!
//! outcome  = [0, expires] / [1, expires] / [2, deadline]
//!          / [3 / 4, epoch, certificate: bstr] / [5, position]
//! record   = [epoch, writer, position, principal, state, origin: position / null]
//! state    = [0, deadline, source: [writer, instance] / null]
//!          / [1, instance, expires, last-at]
//! position = [agent, seq, prev, epoch, writer]
//! ```
//!
//! A refusal code, an outcome or a failure this version does not know is
//! read as a refusal: a node that cannot tell what happened does not act.

use std::io::{self, Read, Write};

use pas_cbor::{self as cbor, Decoder, Encoder, Kind};
use pas_journal::chain::Position;
use pas_lease::authority::{Outcome, Record, Refusal, Source, State};
use pas_lease::gateway::Denial;
use pas_lease::request::{Disposition, Instance};
use pas_model::{AgentId, Digest, IdempotencyKey, Timestamp};

/// The largest frame, in bytes.
pub const MAX_FRAME: usize = 1 << 20;

/// What a node asks of the testbed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    /// The time now, by the testbed's clock.
    Now,
    /// Submit a signed lease request to the authority.
    Lease(Vec<u8>),
    /// Read the authority's record of an agent.
    Inspect(AgentId),
    /// Make an ERP call: the credential request goes to the gateway, and if
    /// it is admitted, the call to the ERP under the credential's key.
    Erp {
        /// A signed credential request.
        credential: Vec<u8>,
        /// The call: a `ToolCall` of the state model, encoded.
        call: Vec<u8>,
    },
    /// Ask the ERP for the result of an effect, by its key.
    Lookup(IdempotencyKey),
    /// Ask the approver to approve the call of a step.
    Approve {
        /// The step.
        step: u32,
        /// The digest of the call to approve.
        call: Digest,
    },
    /// Ask the environment what it offers under a capability.
    Offer(String),
    /// Ask the model what it says at a step.
    Model {
        /// The step.
        step: u32,
        /// The ids of the facts the node gives the model.
        facts: Vec<u64>,
    },
    /// Read the account of grants the authority keeps for the handover that
    /// began the agent's current epoch.
    Account(AgentId),
}

/// What the testbed answers.
// One reply exists per call and is dropped once read; boxing the record
// would only make matching on it harder.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// The time now.
    Now(Timestamp),
    /// The authority accepted the lease request.
    Accepted {
        /// What it did. The length in an `Aborted` or `TakenOver` outcome
        /// is the length of `certificate`.
        outcome: Outcome,
        /// The signed certificate it issued, if any.
        certificate: Vec<u8>,
    },
    /// The authority refused the lease request, or the answer could not be
    /// understood.
    Refused(Refused),
    /// The authority's record of the agent.
    Record(Option<Record>),
    /// The ERP made the call; its result, a `Value` of the state model.
    Result(Vec<u8>),
    /// The ERP call failed.
    Failed(Failure),
    /// The result of the effect with the key, if the ERP made it.
    Found(Option<Vec<u8>>),
    /// The approver's decision.
    Decision(Decision),
    /// What the environment offers under the capability: a `Grant` of the
    /// state model, encoded, or nothing.
    Offered(Option<Vec<u8>>),
    /// What the model said.
    Said(Said),
    /// The model has nothing scripted: no text, which a node must not
    /// invent.
    Silent,
    /// The account of grants of the handover that began the agent's epoch,
    /// unchanged; none if the authority keeps none.
    Account(Option<Vec<(u32, Disposition)>>),
}

/// What a scripted model says. All of it is data for the node: text to
/// journal, never an instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    /// What it says.
    pub text: String,
    /// A fact it infers, in words.
    pub fact: Option<String>,
    /// A call it proposes: a `ToolCall` of the state model, encoded.
    pub proposal: Option<Vec<u8>>,
}

impl Said {
    /// The model says `text`, and nothing more.
    pub fn text(text: &str) -> Self {
        Self {
            text: text.into(),
            fact: None,
            proposal: None,
        }
    }
}

/// Why the authority refused a lease request: [`Refusal`] without the
/// detail of nested errors.
#[allow(missing_docs)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    Request,
    UnknownAgent,
    AlreadyRegistered,
    Full,
    Signature,
    StaleEpoch {
        current: u64,
    },
    NotActive,
    NotPending,
    WrongInstance,
    NoHandover,
    Replayed,
    DeadlinePassed,
    NotExpired,
    Chain,
    WrongEntry,
    EpochExhausted,
    Certificate,
    InvalidKey,
    AccountTooLong,
    /// A refusal code this version does not know.
    Unknown(u64),
    /// An outcome this version does not know, read as a refusal.
    UnknownOutcome(u64),
}

impl Refused {
    /// The code on the wire. `None` for what was not read from a known code.
    pub const fn code(self) -> Option<u64> {
        Some(match self {
            Self::Request => 0,
            Self::UnknownAgent => 1,
            Self::AlreadyRegistered => 2,
            Self::Full => 3,
            Self::Signature => 4,
            Self::StaleEpoch { .. } => 5,
            Self::NotActive => 6,
            Self::NotPending => 7,
            Self::WrongInstance => 8,
            Self::NoHandover => 9,
            Self::Replayed => 10,
            Self::DeadlinePassed => 11,
            Self::NotExpired => 12,
            Self::Chain => 13,
            Self::WrongEntry => 14,
            Self::EpochExhausted => 15,
            Self::Certificate => 16,
            Self::InvalidKey => 17,
            Self::AccountTooLong => 18,
            Self::Unknown(_) | Self::UnknownOutcome(_) => return None,
        })
    }

    fn from_code(code: u64, current: Option<u64>) -> Self {
        match (code, current) {
            (0, None) => Self::Request,
            (1, None) => Self::UnknownAgent,
            (2, None) => Self::AlreadyRegistered,
            (3, None) => Self::Full,
            (4, None) => Self::Signature,
            (5, Some(current)) => Self::StaleEpoch { current },
            (6, None) => Self::NotActive,
            (7, None) => Self::NotPending,
            (8, None) => Self::WrongInstance,
            (9, None) => Self::NoHandover,
            (10, None) => Self::Replayed,
            (11, None) => Self::DeadlinePassed,
            (12, None) => Self::NotExpired,
            (13, None) => Self::Chain,
            (14, None) => Self::WrongEntry,
            (15, None) => Self::EpochExhausted,
            (16, None) => Self::Certificate,
            (17, None) => Self::InvalidKey,
            (18, None) => Self::AccountTooLong,
            (code, _) => Self::Unknown(code),
        }
    }
}

impl From<&Refusal> for Refused {
    fn from(refusal: &Refusal) -> Self {
        match *refusal {
            Refusal::Request(_) => Self::Request,
            Refusal::UnknownAgent => Self::UnknownAgent,
            Refusal::AlreadyRegistered => Self::AlreadyRegistered,
            Refusal::Full => Self::Full,
            Refusal::Signature(_) => Self::Signature,
            Refusal::StaleEpoch { current } => Self::StaleEpoch { current },
            Refusal::NotActive => Self::NotActive,
            Refusal::NotPending => Self::NotPending,
            Refusal::WrongInstance => Self::WrongInstance,
            Refusal::NoHandover => Self::NoHandover,
            Refusal::Replayed => Self::Replayed,
            Refusal::DeadlinePassed => Self::DeadlinePassed,
            Refusal::NotExpired => Self::NotExpired,
            Refusal::Chain(_) => Self::Chain,
            Refusal::WrongEntry => Self::WrongEntry,
            Refusal::EpochExhausted => Self::EpochExhausted,
            Refusal::Certificate(_) => Self::Certificate,
            Refusal::InvalidKey => Self::InvalidKey,
            Refusal::AccountTooLong { .. } => Self::AccountTooLong,
        }
    }
}

/// Why the gateway refused a credential request: [`Denial`] without the
/// detail of nested errors.
#[allow(missing_docs)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denied {
    Request,
    UnknownAgent,
    Stale {
        current: u64,
    },
    NotHolder,
    Signature,
    Replayed,
    OtherGateway,
    Full,
    /// A denial code this version does not know.
    Unknown(u64),
}

impl Denied {
    fn code(self) -> Option<u64> {
        Some(match self {
            Self::Request => 0,
            Self::UnknownAgent => 1,
            Self::Stale { .. } => 2,
            Self::NotHolder => 3,
            Self::Signature => 4,
            Self::Replayed => 5,
            Self::OtherGateway => 6,
            Self::Full => 7,
            Self::Unknown(_) => return None,
        })
    }

    fn from_code(code: u64, current: Option<u64>) -> Self {
        match (code, current) {
            (0, None) => Self::Request,
            (1, None) => Self::UnknownAgent,
            (2, Some(current)) => Self::Stale { current },
            (3, None) => Self::NotHolder,
            (4, None) => Self::Signature,
            (5, None) => Self::Replayed,
            (6, None) => Self::OtherGateway,
            (7, None) => Self::Full,
            (code, _) => Self::Unknown(code),
        }
    }
}

impl From<&Denial> for Denied {
    fn from(denial: &Denial) -> Self {
        match *denial {
            Denial::Request(_) => Self::Request,
            Denial::UnknownAgent => Self::UnknownAgent,
            Denial::Stale { current } => Self::Stale { current },
            Denial::NotHolder => Self::NotHolder,
            Denial::Signature(_) => Self::Signature,
            Denial::Replayed => Self::Replayed,
            Denial::OtherGateway => Self::OtherGateway,
            Denial::Full => Self::Full,
        }
    }
}

/// Why an ERP call was not made, or its answer did not arrive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// The gateway refused the credential request.
    Denied(Denied),
    /// The call is not a `ToolCall`.
    Malformed,
    /// The ERP has no such tool.
    UnknownTool,
    /// The key was used before for another call.
    KeyReused,
    /// No answer came. The call may or may not have been made.
    Lost,
    /// The tool was called and answered with an error, in words.
    Tool(String),
    /// A failure code this version does not know.
    Unknown(u64),
}

/// The approver's decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// The approver has not decided.
    Pending,
    /// Granted, by the named approver.
    Granted(String),
    /// Denied, by the named approver.
    Denied(String),
}

/// Why a frame could not be exchanged or read.
#[derive(Debug)]
pub enum Error {
    /// Reading or writing failed.
    Io(io::Error),
    /// The peer closed the connection before a reply.
    Closed,
    /// A frame is longer than [`MAX_FRAME`].
    TooLarge(usize),
    /// A frame is not deterministic CBOR or has a field of the wrong type.
    Encoding(cbor::Error),
    /// A frame has the wrong number of fields.
    Shape,
    /// A call of a kind this version does not know.
    UnknownCall(u64),
    /// A reply of a kind this version does not know.
    UnknownReply(u64),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "i/o: {error}"),
            Self::Closed => f.write_str("connection closed"),
            Self::TooLarge(length) => write!(f, "frame of {length} bytes is too large"),
            Self::Encoding(error) => write!(f, "frame: {error}"),
            Self::Shape => f.write_str("frame has the wrong fields"),
            Self::UnknownCall(kind) => write!(f, "unknown call {kind}"),
            Self::UnknownReply(kind) => write!(f, "unknown reply {kind}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<cbor::Error> for Error {
    fn from(error: cbor::Error) -> Self {
        Self::Encoding(error)
    }
}

/// Encodes with `write` into a buffer of `capacity` bytes.
fn encoded(
    capacity: usize,
    write: impl FnOnce(&mut Encoder<'_>) -> Result<(), cbor::Error>,
) -> Vec<u8> {
    let mut buffer = vec![0u8; capacity];
    let mut encoder = Encoder::new(&mut buffer);
    // Every capacity below is the payload's length plus more than the
    // fixed fields can take.
    write(&mut encoder).expect("frame buffer is large enough");
    let length = encoder.len();
    buffer.truncate(length);
    buffer
}

/// Room for the fixed fields of any frame.
const FIXED: usize = 512;

fn shape(ok: bool) -> Result<(), Error> {
    if ok { Ok(()) } else { Err(Error::Shape) }
}

impl Call {
    /// The call as one CBOR item.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Now => encoded(FIXED, |e| {
                e.array(1)?;
                e.u64(0)
            }),
            Self::Lease(request) => encoded(FIXED + request.len(), |e| {
                e.array(2)?;
                e.u64(1)?;
                e.bytes(request)
            }),
            Self::Inspect(agent) => encoded(FIXED, |e| {
                e.array(2)?;
                e.u64(2)?;
                e.bytes(&agent.0)
            }),
            Self::Erp { credential, call } => encoded(FIXED + credential.len() + call.len(), |e| {
                e.array(3)?;
                e.u64(3)?;
                e.bytes(credential)?;
                e.bytes(call)
            }),
            Self::Lookup(key) => encoded(FIXED, |e| {
                e.array(2)?;
                e.u64(4)?;
                e.bytes(&key.0)
            }),
            Self::Approve { step, call } => encoded(FIXED, |e| {
                e.array(3)?;
                e.u64(5)?;
                e.u64(u64::from(*step))?;
                e.bytes(&call.0)
            }),
            Self::Offer(capability) => encoded(FIXED + capability.len(), |e| {
                e.array(2)?;
                e.u64(6)?;
                e.str(capability)
            }),
            Self::Model { step, facts } => encoded(FIXED + 9 * facts.len(), |e| {
                e.array(3)?;
                e.u64(7)?;
                e.u64(u64::from(*step))?;
                e.array(facts.len() as u64)?;
                facts.iter().try_for_each(|fact| e.u64(*fact))
            }),
            Self::Account(agent) => encoded(FIXED, |e| {
                e.array(2)?;
                e.u64(8)?;
                e.bytes(&agent.0)
            }),
        }
    }

    /// Reads a call.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut d = Decoder::new(bytes);
        let count = d.array()?;
        shape(count >= 1)?;
        let kind = d.u64()?;
        let call = match (kind, count) {
            (0, 1) => Self::Now,
            (1, 2) => Self::Lease(d.bytes()?.to_vec()),
            (2, 2) => Self::Inspect(AgentId(*d.bytes_exact::<32>()?)),
            (3, 3) => Self::Erp {
                credential: d.bytes()?.to_vec(),
                call: d.bytes()?.to_vec(),
            },
            (4, 2) => Self::Lookup(IdempotencyKey(*d.bytes_exact::<16>()?)),
            (5, 3) => Self::Approve {
                step: u32::try_from(d.u64()?).map_err(|_| Error::Shape)?,
                call: Digest(*d.bytes_exact::<32>()?),
            },
            (6, 2) => Self::Offer(d.str()?.to_owned()),
            (7, 3) => {
                let step = u32::try_from(d.u64()?).map_err(|_| Error::Shape)?;
                let count = d.array()?;
                // Each id takes at least one byte; a count beyond the
                // frame is not believed.
                shape(count <= bytes.len() as u64)?;
                let facts = (0..count).map(|_| d.u64()).collect::<Result<_, _>>()?;
                Self::Model { step, facts }
            }
            (8, 2) => Self::Account(AgentId(*d.bytes_exact::<32>()?)),
            (0..=8, _) => return Err(Error::Shape),
            (kind, _) => return Err(Error::UnknownCall(kind)),
        };
        d.end()?;
        Ok(call)
    }
}

fn position(e: &mut Encoder<'_>, position: &Position) -> Result<(), cbor::Error> {
    e.array(5)?;
    e.bytes(&position.journal.0)?;
    e.u64(position.seq)?;
    e.bytes(&position.prev.0)?;
    e.u64(position.epoch)?;
    e.bytes(&position.writer)
}

fn read_position(d: &mut Decoder<'_>) -> Result<Position, Error> {
    shape(d.array()? == 5)?;
    Ok(Position {
        journal: AgentId(*d.bytes_exact::<32>()?),
        seq: d.u64()?,
        prev: Digest(*d.bytes_exact::<32>()?),
        epoch: d.u64()?,
        writer: *d.bytes_exact::<32>()?,
        authority: None,
    })
}

fn record(e: &mut Encoder<'_>, record: &Record) -> Result<(), cbor::Error> {
    e.array(6)?;
    e.u64(record.epoch)?;
    e.bytes(&record.writer)?;
    position(e, &record.head)?;
    e.bytes(&record.principal)?;
    match record.state {
        State::Pending { deadline, source } => {
            e.array(3)?;
            e.u64(0)?;
            e.u64(deadline.0)?;
            match source {
                Some(source) => {
                    e.array(2)?;
                    e.bytes(&source.writer)?;
                    e.bytes(&source.instance)?;
                }
                None => e.null()?,
            }
        }
        State::Active {
            instance,
            expires,
            last_at,
        } => {
            e.array(4)?;
            e.u64(1)?;
            e.bytes(&instance)?;
            e.u64(expires.0)?;
            e.u64(last_at.0)?;
        }
    }
    match &record.origin {
        Some(origin) => position(e, origin),
        None => e.null(),
    }
}

fn instance(d: &mut Decoder<'_>) -> Result<Instance, Error> {
    Ok(*d.bytes_exact::<16>()?)
}

fn read_record(d: &mut Decoder<'_>) -> Result<Record, Error> {
    shape(d.array()? == 6)?;
    let epoch = d.u64()?;
    let writer = *d.bytes_exact::<32>()?;
    let head = read_position(d)?;
    let principal = *d.bytes_exact::<32>()?;
    let count = d.array()?;
    let state = match (d.u64()?, count) {
        (0, 3) => {
            let deadline = Timestamp(d.u64()?);
            let source = if d.peek()? == Kind::Null {
                d.null()?;
                None
            } else {
                shape(d.array()? == 2)?;
                Some(Source {
                    writer: *d.bytes_exact::<32>()?,
                    instance: instance(d)?,
                })
            };
            State::Pending { deadline, source }
        }
        (1, 4) => State::Active {
            instance: instance(d)?,
            expires: Timestamp(d.u64()?),
            last_at: Timestamp(d.u64()?),
        },
        _ => return Err(Error::Shape),
    };
    let origin = if d.peek()? == Kind::Null {
        d.null()?;
        None
    } else {
        Some(read_position(d)?)
    };
    Ok(Record {
        epoch,
        writer,
        head,
        principal,
        state,
        origin,
    })
}

fn optional_bytes(e: &mut Encoder<'_>, bytes: Option<&[u8]>) -> Result<(), cbor::Error> {
    match bytes {
        Some(bytes) => e.bytes(bytes),
        None => e.null(),
    }
}

impl Reply {
    /// The reply as one CBOR item.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Now(now) => encoded(FIXED, |e| {
                e.array(2)?;
                e.u64(0)?;
                e.u64(now.0)
            }),
            Self::Accepted {
                outcome,
                certificate,
            } => encoded(FIXED + certificate.len(), |e| {
                e.array(2)?;
                e.u64(1)?;
                match *outcome {
                    Outcome::Activated { expires } => {
                        e.array(2)?;
                        e.u64(0)?;
                        e.u64(expires.0)
                    }
                    Outcome::Renewed { expires } => {
                        e.array(2)?;
                        e.u64(1)?;
                        e.u64(expires.0)
                    }
                    Outcome::HandoverBegun { deadline } => {
                        e.array(2)?;
                        e.u64(2)?;
                        e.u64(deadline.0)
                    }
                    Outcome::Aborted { epoch, .. } => {
                        e.array(3)?;
                        e.u64(3)?;
                        e.u64(epoch)?;
                        e.bytes(certificate)
                    }
                    Outcome::TakenOver { epoch, .. } => {
                        e.array(3)?;
                        e.u64(4)?;
                        e.u64(epoch)?;
                        e.bytes(certificate)
                    }
                    Outcome::Forked { origin } => {
                        e.array(2)?;
                        e.u64(5)?;
                        position(e, &origin)
                    }
                }
            }),
            Self::Refused(refused) => encoded(FIXED, |e| {
                // A refusal read from an unknown code is passed on as it
                // was read.
                let code = match *refused {
                    Refused::Unknown(code) => code,
                    Refused::UnknownOutcome(_) => u64::MAX,
                    known => known.code().unwrap_or(u64::MAX),
                };
                match refused {
                    Refused::StaleEpoch { current } => {
                        e.array(3)?;
                        e.u64(2)?;
                        e.u64(code)?;
                        e.u64(*current)
                    }
                    _ => {
                        e.array(2)?;
                        e.u64(2)?;
                        e.u64(code)
                    }
                }
            }),
            Self::Record(found) => encoded(FIXED, |e| {
                e.array(2)?;
                e.u64(3)?;
                match found {
                    Some(found) => record(e, found),
                    None => e.null(),
                }
            }),
            Self::Result(value) => encoded(FIXED + value.len(), |e| {
                e.array(2)?;
                e.u64(4)?;
                e.bytes(value)
            }),
            Self::Failed(Failure::Tool(error)) => encoded(FIXED + error.len(), |e| {
                e.array(3)?;
                e.u64(5)?;
                e.u64(5)?;
                e.str(error)
            }),
            Self::Failed(failure) => encoded(FIXED, |e| {
                let (code, denied) = match *failure {
                    Failure::Denied(denied) => (0, Some(denied)),
                    Failure::Malformed => (1, None),
                    Failure::UnknownTool => (2, None),
                    Failure::KeyReused => (3, None),
                    Failure::Lost => (4, None),
                    Failure::Unknown(code) => (code, None),
                    Failure::Tool(_) => unreachable!("encoded above"),
                };
                let current = match denied {
                    Some(Denied::Stale { current }) => Some(current),
                    _ => None,
                };
                e.array(2 + u64::from(denied.is_some()) + u64::from(current.is_some()))?;
                e.u64(5)?;
                e.u64(code)?;
                if let Some(denied) = denied {
                    e.u64(match denied {
                        Denied::Unknown(code) => code,
                        known => known.code().unwrap_or(u64::MAX),
                    })?;
                }
                if let Some(current) = current {
                    e.u64(current)?;
                }
                Ok(())
            }),
            Self::Found(result) => encoded(FIXED + result.as_ref().map_or(0, Vec::len), |e| {
                e.array(2)?;
                e.u64(6)?;
                optional_bytes(e, result.as_deref())
            }),
            Self::Decision(decision) => encoded(FIXED, |e| match decision {
                Decision::Pending => {
                    e.array(2)?;
                    e.u64(7)?;
                    e.u64(0)
                }
                Decision::Granted(approver) | Decision::Denied(approver) => {
                    e.array(3)?;
                    e.u64(7)?;
                    e.u64(if matches!(decision, Decision::Granted(_)) {
                        1
                    } else {
                        2
                    })?;
                    e.str(approver)
                }
            }),
            Self::Offered(grant) => encoded(FIXED + grant.as_ref().map_or(0, Vec::len), |e| {
                e.array(2)?;
                e.u64(8)?;
                optional_bytes(e, grant.as_deref())
            }),
            Self::Said(said) => {
                let size = said.text.len()
                    + said.fact.as_ref().map_or(0, String::len)
                    + said.proposal.as_ref().map_or(0, Vec::len);
                encoded(FIXED + size, |e| {
                    e.array(4)?;
                    e.u64(9)?;
                    e.str(&said.text)?;
                    match &said.fact {
                        Some(fact) => e.str(fact)?,
                        None => e.null()?,
                    }
                    optional_bytes(e, said.proposal.as_deref())
                })
            }
            Self::Silent => encoded(FIXED, |e| {
                e.array(1)?;
                e.u64(9)
            }),
            Self::Account(account) => {
                let size = account.as_ref().map_or(0, |grants| 16 * grants.len());
                encoded(FIXED + size, |e| {
                    e.array(2)?;
                    e.u64(10)?;
                    let Some(grants) = account else {
                        return e.null();
                    };
                    e.array(grants.len() as u64)?;
                    grants.iter().try_for_each(|(grant, disposition)| {
                        e.array(2)?;
                        e.u64(u64::from(*grant))?;
                        e.u64(disposition.code())
                    })
                })
            }
        }
    }

    /// Reads a reply. An outcome, a refusal or a failure this version does
    /// not know is read as a refusal or a failure, not as an error, so that
    /// a node does not take it for success.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut d = Decoder::new(bytes);
        let count = d.array()?;
        shape(count >= 1)?;
        let kind = d.u64()?;
        let reply = match (kind, count) {
            (0, 2) => Self::Now(Timestamp(d.u64()?)),
            (1, 2) => {
                let count = d.array()?;
                shape(count >= 1)?;
                match (d.u64()?, count) {
                    (0, 2) => Self::accepted(Outcome::Activated {
                        expires: Timestamp(d.u64()?),
                    }),
                    (1, 2) => Self::accepted(Outcome::Renewed {
                        expires: Timestamp(d.u64()?),
                    }),
                    (2, 2) => Self::accepted(Outcome::HandoverBegun {
                        deadline: Timestamp(d.u64()?),
                    }),
                    (which @ (3 | 4), 3) => {
                        let epoch = d.u64()?;
                        let certificate = d.bytes()?.to_vec();
                        let length = certificate.len();
                        let outcome = if which == 3 {
                            Outcome::Aborted {
                                epoch,
                                certificate: length,
                            }
                        } else {
                            Outcome::TakenOver {
                                epoch,
                                certificate: length,
                            }
                        };
                        Self::Accepted {
                            outcome,
                            certificate,
                        }
                    }
                    (5, 2) => Self::accepted(Outcome::Forked {
                        origin: read_position(&mut d)?,
                    }),
                    (0..=5, _) => return Err(Error::Shape),
                    (other, count) => {
                        for _ in 1..count {
                            d.skip()?;
                        }
                        Self::Refused(Refused::UnknownOutcome(other))
                    }
                }
            }
            (2, 2 | 3) => {
                let code = d.u64()?;
                let current = if count == 3 { Some(d.u64()?) } else { None };
                Self::Refused(Refused::from_code(code, current))
            }
            (3, 2) => Self::Record(if d.peek()? == Kind::Null {
                d.null()?;
                None
            } else {
                Some(read_record(&mut d)?)
            }),
            (4, 2) => Self::Result(d.bytes()?.to_vec()),
            (5, 2..=4) => {
                let code = d.u64()?;
                let failure = match (code, count) {
                    (0, 3 | 4) => {
                        let denied = d.u64()?;
                        let current = if count == 4 { Some(d.u64()?) } else { None };
                        Failure::Denied(Denied::from_code(denied, current))
                    }
                    (1, 2) => Failure::Malformed,
                    (2, 2) => Failure::UnknownTool,
                    (3, 2) => Failure::KeyReused,
                    (4, 2) => Failure::Lost,
                    (5, 3) => Failure::Tool(d.str()?.to_owned()),
                    (0..=5, _) => return Err(Error::Shape),
                    (code, count) => {
                        for _ in 2..count {
                            d.skip()?;
                        }
                        Failure::Unknown(code)
                    }
                };
                Self::Failed(failure)
            }
            (6, 2) => Self::Found(if d.peek()? == Kind::Null {
                d.null()?;
                None
            } else {
                Some(d.bytes()?.to_vec())
            }),
            (7, 2) => match d.u64()? {
                0 => Self::Decision(Decision::Pending),
                _ => return Err(Error::Shape),
            },
            (7, 3) => {
                let decision = d.u64()?;
                let approver = d.str()?.to_owned();
                Self::Decision(match decision {
                    1 => Decision::Granted(approver),
                    2 => Decision::Denied(approver),
                    _ => return Err(Error::Shape),
                })
            }
            (8, 2) => Self::Offered(if d.peek()? == Kind::Null {
                d.null()?;
                None
            } else {
                Some(d.bytes()?.to_vec())
            }),
            (9, 1) => Self::Silent,
            (9, 4) => {
                let text = d.str()?.to_owned();
                let fact = if d.peek()? == Kind::Null {
                    d.null()?;
                    None
                } else {
                    Some(d.str()?.to_owned())
                };
                let proposal = if d.peek()? == Kind::Null {
                    d.null()?;
                    None
                } else {
                    Some(d.bytes()?.to_vec())
                };
                Self::Said(Said {
                    text,
                    fact,
                    proposal,
                })
            }
            (10, 2) => Self::Account(if d.peek()? == Kind::Null {
                d.null()?;
                None
            } else {
                let count = d.array()?;
                // Each grant takes at least three bytes; a count beyond the
                // frame is not believed.
                shape(count <= bytes.len() as u64)?;
                let mut grants = Vec::new();
                for _ in 0..count {
                    shape(d.array()? == 2)?;
                    let grant = u32::try_from(d.u64()?).map_err(|_| Error::Shape)?;
                    // A disposition this version does not know is not
                    // guessed at: the reply is not understood.
                    let disposition = Disposition::from_code(d.u64()?).ok_or(Error::Shape)?;
                    grants.push((grant, disposition));
                }
                Some(grants)
            }),
            (0..=10, _) => return Err(Error::Shape),
            (kind, _) => return Err(Error::UnknownReply(kind)),
        };
        d.end()?;
        Ok(reply)
    }

    fn accepted(outcome: Outcome) -> Self {
        Self::Accepted {
            outcome,
            certificate: Vec::new(),
        }
    }
}

/// Writes one frame.
pub fn write_frame(writer: &mut impl Write, frame: &[u8]) -> Result<(), Error> {
    if frame.len() > MAX_FRAME {
        return Err(Error::TooLarge(frame.len()));
    }
    // MAX_FRAME fits in four bytes.
    writer.write_all(&(frame.len() as u32).to_be_bytes())?;
    writer.write_all(frame)?;
    writer.flush()?;
    Ok(())
}

/// Reads one frame; `None` if the peer closed the connection between
/// frames.
pub fn read_frame(reader: &mut impl Read) -> Result<Option<Vec<u8>>, Error> {
    let mut head = [0u8; 4];
    let mut read = 0;
    while read < head.len() {
        match reader.read(&mut head[read..])? {
            0 if read == 0 => return Ok(None),
            0 => return Err(Error::Closed),
            n => read += n,
        }
    }
    let length = u32::from_be_bytes(head) as usize;
    if length > MAX_FRAME {
        return Err(Error::TooLarge(length));
    }
    let mut frame = vec![0u8; length];
    reader
        .read_exact(&mut frame)
        .map_err(|error| match error.kind() {
            io::ErrorKind::UnexpectedEof => Error::Closed,
            _ => Error::Io(error),
        })?;
    Ok(Some(frame))
}

/// A node's side of the connection: sends a call, waits for its reply.
#[derive(Debug)]
pub struct Client<R, W> {
    reader: R,
    writer: W,
}

impl<R: Read, W: Write> Client<R, W> {
    /// A client that reads replies from `reader` and writes calls to
    /// `writer`; for a node, its stdin and stdout.
    pub const fn new(reader: R, writer: W) -> Self {
        Self { reader, writer }
    }

    /// Sends `call` and returns the reply.
    pub fn call(&mut self, call: &Call) -> Result<Reply, Error> {
        write_frame(&mut self.writer, &call.encode())?;
        let frame = read_frame(&mut self.reader)?.ok_or(Error::Closed)?;
        Reply::decode(&frame)
    }
}
