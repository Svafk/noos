//! The lease authority (`specification/ownership.md`, sections 2 to 6).
//!
//! The authority keeps one [`Record`] per agent and changes it only through
//! signed requests. Each request is checked against the record as it is and
//! either changes it as a whole or not at all: [`Authority::submit`] takes
//! `&mut self`, so a caller that shares the authority between threads or
//! connections serialises requests, and the comparison and the swap are one
//! step.
//!
//! The authority is a pure state machine. The time comes from the caller and
//! nothing is sent over a network.

use pas_journal::certificate::{self, Certificate, Reason};
use pas_journal::chain::Position;
use pas_journal::entry::{self, Body, Entry};
use pas_journal::envelope::{self, KEY_LEN, Signer};
use pas_model::{AgentId, Timestamp};

use crate::request::{self, CONTEXT_LEASE_REQUEST, Instance, Operation, Request};

/// The largest signed certificate, in bytes.
pub const MAX_CERTIFICATE_LEN: usize = 256;

/// Who held the lease before a handover, and alone may abort it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Source {
    /// The writer before the handover.
    pub writer: [u8; KEY_LEN],
    /// The instance that held the lease before the handover.
    pub instance: Instance,
}

/// Whether an instance holds the lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// The writer of the epoch has been named, but no instance holds the
    /// lease.
    Pending {
        /// Until when an instance of the writer may activate.
        deadline: Timestamp,
        /// After a handover, the source; otherwise none.
        source: Option<Source>,
    },
    /// An instance holds the lease.
    Active {
        /// The instance that holds the lease.
        instance: Instance,
        /// When the lease ends unless it is renewed, by the authority's
        /// clock.
        expires: Timestamp,
        /// The requester's clock in the last request of the holder that
        /// was accepted. A later request of the holder must be later.
        last_at: Timestamp,
    },
}

/// The lease record of one agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record {
    /// The epoch of the lease.
    pub epoch: u64,
    /// The writer of that epoch.
    pub writer: [u8; KEY_LEN],
    /// The position after the last journal entry the authority knows of:
    /// its known position (`journal.md`, section 5.3). Its `journal` is the
    /// agent.
    pub head: Position,
    /// The principal, who may order a takeover.
    pub principal: [u8; KEY_LEN],
    /// Whether an instance holds the lease.
    pub state: State,
    /// For a forked agent, the parent's known position when the fork was
    /// registered: the parent's identifier and its last shared entry.
    pub origin: Option<Position>,
}

impl Record {
    /// The agent the record is about.
    pub const fn journal(&self) -> AgentId {
        self.head.journal
    }

    /// Whether `instance` holds the lease at `now`, by the authority's
    /// clock.
    pub fn is_held_by(&self, instance: &Instance, now: Timestamp) -> bool {
        matches!(self.state, State::Active { instance: held, expires, .. }
            if held == *instance && now < expires)
    }
}

/// Why a request was refused. A refused request changes nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The request is not a well-formed signed request.
    Request(request::Error),
    /// No agent with this identifier is registered.
    UnknownAgent,
    /// An agent with this identifier is registered already.
    AlreadyRegistered,
    /// The authority has no room for another agent.
    Full,
    /// The request is not signed by the key its operation requires.
    Signature(envelope::Error),
    /// The request expects another epoch than the current one.
    StaleEpoch {
        /// The current epoch.
        current: u64,
    },
    /// The operation requires an instance to hold the lease, and none does.
    NotActive,
    /// The operation requires that no instance hold the lease, and one
    /// does.
    NotPending,
    /// The request names another instance than the one that holds the lease,
    /// or than the source of the handover.
    WrongInstance,
    /// No handover is pending, so there is nothing to abort.
    NoHandover,
    /// The request is not later than the last accepted request of the
    /// holder.
    Replayed,
    /// The deadline to activate has passed.
    DeadlinePassed,
    /// The lease has not expired, so it cannot be taken over.
    NotExpired,
    /// The journal entry in the request is not a valid signed entry of the
    /// writer.
    Entry(entry::Error),
    /// The journal entry is of another journal or epoch, or of a kind the
    /// operation does not take.
    WrongEntry,
    /// The journal entry is behind what the authority knows.
    Behind,
    /// The journal entry is at the head the authority knows, but is another
    /// entry.
    Diverged,
    /// The epoch cannot advance further.
    EpochExhausted,
    /// The certificate could not be produced.
    Certificate(certificate::Error),
}

impl core::fmt::Display for Refusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Request(error) => write!(f, "request: {error}"),
            Self::UnknownAgent => f.write_str("unknown agent"),
            Self::AlreadyRegistered => f.write_str("agent registered already"),
            Self::Full => f.write_str("no room for another agent"),
            Self::Signature(error) => write!(f, "request signature: {error}"),
            Self::StaleEpoch { current } => {
                write!(f, "stale epoch; the current epoch is {current}")
            }
            Self::NotActive => f.write_str("no instance holds the lease"),
            Self::NotPending => f.write_str("an instance holds the lease"),
            Self::WrongInstance => f.write_str("another instance"),
            Self::NoHandover => f.write_str("no handover to abort"),
            Self::Replayed => f.write_str("request not later than the last one"),
            Self::DeadlinePassed => f.write_str("deadline to activate has passed"),
            Self::NotExpired => f.write_str("lease has not expired"),
            Self::Entry(error) => write!(f, "journal entry: {error}"),
            Self::WrongEntry => f.write_str("journal entry of another journal, epoch or kind"),
            Self::Behind => f.write_str("journal entry behind the known head"),
            Self::Diverged => f.write_str("journal entry differs from the known head"),
            Self::EpochExhausted => f.write_str("epochs exhausted"),
            Self::Certificate(error) => write!(f, "certificate: {error}"),
        }
    }
}

impl core::error::Error for Refusal {}

/// What an accepted request did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The instance holds the lease until `expires`.
    Activated {
        /// When the lease ends unless renewed, by the authority's clock.
        expires: Timestamp,
    },
    /// The lease was extended to `expires` and the head moved to the entry.
    Renewed {
        /// When the lease ends unless renewed, by the authority's clock.
        expires: Timestamp,
    },
    /// The handover is pending until `deadline`.
    HandoverBegun {
        /// Until when the destination may activate.
        deadline: Timestamp,
    },
    /// The handover was cancelled. The source holds the lease in `epoch`
    /// and continues the journal with the certificate written to `out`.
    Aborted {
        /// The epoch the source writes in.
        epoch: u64,
        /// The length of the signed certificate in `out`.
        certificate: usize,
    },
    /// The lease moved to the new writer in `epoch`, which continues the
    /// journal with the certificate written to `out` once it activates.
    TakenOver {
        /// The epoch the new writer writes in.
        epoch: u64,
        /// The length of the signed certificate in `out`.
        certificate: usize,
    },
    /// A new agent was registered, forked from this one at `origin`: the
    /// parent's known position. Its first writer may activate it in epoch
    /// [`FORK_EPOCH`].
    Forked {
        /// The parent's head when the fork was registered.
        origin: Position,
    },
}

/// The first epoch of a forked agent.
pub const FORK_EPOCH: u64 = 0;

/// The lease authority for up to `AGENTS` agents.
#[derive(Debug, Clone)]
pub struct Authority<S, const AGENTS: usize> {
    signer: S,
    term: u64,
    handover: u64,
    records: [Option<Record>; AGENTS],
}

impl<S: Signer, const AGENTS: usize> Authority<S, AGENTS> {
    /// An authority that signs certificates with `signer`, grants leases of
    /// `term` milliseconds and keeps a handover open for `handover`
    /// milliseconds.
    pub const fn new(signer: S, term: u64, handover: u64) -> Self {
        Self {
            signer,
            term,
            handover,
            records: [None; AGENTS],
        }
    }

    /// The public key that verifies the authority's certificates.
    pub fn public_key(&self) -> [u8; KEY_LEN] {
        self.signer.public_key()
    }

    /// Registers an agent with its genesis position and its principal.
    /// No instance holds its lease until one of the first writer activates,
    /// before `deadline`.
    pub fn register(
        &mut self,
        genesis: Position,
        principal: [u8; KEY_LEN],
        deadline: Timestamp,
    ) -> Result<(), Refusal> {
        if self.inspect(&genesis.journal).is_some() {
            return Err(Refusal::AlreadyRegistered);
        }
        let slot = self
            .records
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(Refusal::Full)?;
        *slot = Some(Record {
            epoch: genesis.epoch,
            writer: genesis.writer,
            head: Position {
                authority: None,
                ..genesis
            },
            principal,
            state: State::Pending {
                deadline,
                source: None,
            },
            origin: None,
        });
        Ok(())
    }

    /// The record of `journal`. Reading it changes nothing.
    pub fn inspect(&self, journal: &AgentId) -> Option<&Record> {
        self.records
            .iter()
            .flatten()
            .find(|record| record.head.journal == *journal)
    }

    /// Checks and applies a signed request at `now`, by the authority's
    /// clock. A certificate, if one is issued, is written to `out`, which
    /// must hold [`MAX_CERTIFICATE_LEN`] bytes.
    ///
    /// On refusal the record is unchanged.
    pub fn submit(
        &mut self,
        bytes: &[u8],
        now: Timestamp,
        out: &mut [u8],
    ) -> Result<Outcome, Refusal> {
        let (request, unverified) = Request::parse(bytes).map_err(Refusal::Request)?;
        let slot = self
            .records
            .iter_mut()
            .flatten()
            .find(|record| record.head.journal == request.journal)
            .ok_or(Refusal::UnknownAgent)?;
        let mut record = *slot;
        let mut child = None;

        // A former holder learns that it was superseded, whatever key it
        // signs with. The epoch is not secret: every gateway reveals it too.
        if request.epoch != record.epoch {
            return Err(Refusal::StaleEpoch {
                current: record.epoch,
            });
        }

        // The key the operation must be signed by.
        let key = match request.operation {
            Operation::TakeOver { .. } => record.principal,
            Operation::Abort { .. } => match record.state {
                State::Pending {
                    source: Some(source),
                    ..
                } => source.writer,
                _ => return Err(Refusal::NoHandover),
            },
            _ => record.writer,
        };
        unverified
            .verify(CONTEXT_LEASE_REQUEST, &key)
            .map_err(Refusal::Signature)?;

        let outcome = match request.operation {
            Operation::Activate { instance } => {
                let State::Pending { deadline, .. } = record.state else {
                    return Err(Refusal::NotPending);
                };
                if now >= deadline {
                    return Err(Refusal::DeadlinePassed);
                }
                let expires = later(now, self.term);
                record.state = State::Active {
                    instance,
                    expires,
                    last_at: request.at,
                };
                Outcome::Activated { expires }
            }

            Operation::Renew { instance, entry } => {
                holder(&record, &instance, request.at)?;
                let sealed = Entry::open(entry, &record.writer).map_err(Refusal::Entry)?;
                match sealed.entry.body {
                    Body::LeaseTransfer { .. } => return Err(Refusal::WrongEntry),
                    Body::CertifiedTransfer { to, epoch, .. }
                        if to != record.writer || epoch != record.epoch =>
                    {
                        return Err(Refusal::WrongEntry);
                    }
                    _ => {}
                }
                record.head = advance(&record, &sealed.entry, sealed.digest)?;
                let expires = later(now, self.term);
                record.state = State::Active {
                    instance,
                    expires,
                    last_at: request.at,
                };
                Outcome::Renewed { expires }
            }

            Operation::BeginHandover {
                instance, entry, ..
            } => {
                holder(&record, &instance, request.at)?;
                let sealed = Entry::open(entry, &record.writer).map_err(Refusal::Entry)?;
                let Body::LeaseTransfer { to, epoch } = sealed.entry.body else {
                    return Err(Refusal::WrongEntry);
                };
                if Some(epoch) != record.epoch.checked_add(1) {
                    return Err(Refusal::WrongEntry);
                }
                let mut head = advance(&record, &sealed.entry, sealed.digest)?;
                head.epoch = epoch;
                head.writer = to;
                let deadline = later(now, self.handover);
                record.state = State::Pending {
                    deadline,
                    source: Some(Source {
                        writer: record.writer,
                        instance,
                    }),
                };
                record.head = head;
                record.epoch = epoch;
                record.writer = to;
                Outcome::HandoverBegun { deadline }
            }

            Operation::Abort { instance } => {
                let State::Pending {
                    source: Some(source),
                    ..
                } = record.state
                else {
                    return Err(Refusal::NoHandover);
                };
                if instance != source.instance {
                    return Err(Refusal::WrongInstance);
                }
                let epoch = record.epoch.checked_add(1).ok_or(Refusal::EpochExhausted)?;
                let certificate =
                    self.certify(&record, epoch, source.writer, Reason::Abort, out)?;
                record.epoch = epoch;
                record.writer = source.writer;
                record.state = State::Active {
                    instance,
                    expires: later(now, self.term),
                    last_at: request.at,
                };
                Outcome::Aborted { epoch, certificate }
            }

            Operation::TakeOver { writer, deadline } => {
                let ended = match record.state {
                    State::Active { expires, .. } => expires,
                    State::Pending { deadline, .. } => deadline,
                };
                if now < ended {
                    return Err(Refusal::NotExpired);
                }
                let epoch = record.epoch.checked_add(1).ok_or(Refusal::EpochExhausted)?;
                let certificate = self.certify(&record, epoch, writer, Reason::Takeover, out)?;
                record.epoch = epoch;
                record.writer = writer;
                record.state = State::Pending {
                    deadline,
                    source: None,
                };
                Outcome::TakenOver { epoch, certificate }
            }

            Operation::Fork {
                instance,
                agent,
                writer,
                principal,
            } => {
                holder(&record, &instance, request.at)?;
                if agent == record.journal() || self.inspect(&agent).is_some() {
                    return Err(Refusal::AlreadyRegistered);
                }
                if !self.records.iter().any(Option::is_none) {
                    return Err(Refusal::Full);
                }
                if let State::Active { last_at, .. } = &mut record.state {
                    *last_at = request.at;
                }
                let origin = record.head;
                child = Some(Record {
                    epoch: FORK_EPOCH,
                    writer,
                    head: Position::genesis(agent, writer, FORK_EPOCH),
                    principal,
                    state: State::Pending {
                        deadline: later(now, self.handover),
                        source: None,
                    },
                    origin: Some(origin),
                });
                Outcome::Forked { origin }
            }
        };

        *self
            .records
            .iter_mut()
            .flatten()
            .find(|slot| slot.head.journal == request.journal)
            .ok_or(Refusal::UnknownAgent)? = record;
        if let Some(child) = child
            && let Some(slot) = self.records.iter_mut().find(|slot| slot.is_none())
        {
            *slot = Some(child);
        }
        Ok(outcome)
    }

    /// Signs a certificate for `writer` to continue the journal in `epoch`,
    /// at the authority's head and nowhere else.
    fn certify(
        &self,
        record: &Record,
        epoch: u64,
        writer: [u8; KEY_LEN],
        reason: Reason,
        out: &mut [u8],
    ) -> Result<usize, Refusal> {
        let certificate = Certificate {
            journal: record.head.journal,
            seq: record.head.seq,
            prev: record.head.prev,
            epoch,
            writer,
            reason,
        };
        let mut scratch = [0u8; MAX_CERTIFICATE_LEN];
        certificate
            .seal(&self.signer, &mut scratch, out)
            .map_err(Refusal::Certificate)
    }
}

/// Checks that `instance` holds the lease and that a request of it at `at`
/// is later than its last.
fn holder(record: &Record, instance: &Instance, at: Timestamp) -> Result<(), Refusal> {
    let State::Active {
        instance: held,
        last_at,
        ..
    } = record.state
    else {
        return Err(Refusal::NotActive);
    };
    if held != *instance {
        return Err(Refusal::WrongInstance);
    }
    if at <= last_at {
        return Err(Refusal::Replayed);
    }
    Ok(())
}

/// The head after `entry`, which the writer signed, or why the entry does
/// not move it.
///
/// The authority does not see the entries between its head and `entry`; it
/// relies on the writer's signature, as the writer is the only party that
/// can append in its epoch.
fn advance(
    record: &Record,
    entry: &Entry<'_>,
    digest: pas_model::Digest,
) -> Result<Position, Refusal> {
    let header = &entry.header;
    if header.journal != record.head.journal || header.epoch != record.epoch {
        return Err(Refusal::WrongEntry);
    }
    let next = header.seq.checked_add(1).ok_or(Refusal::WrongEntry)?;
    if next < record.head.seq {
        return Err(Refusal::Behind);
    }
    if next == record.head.seq && digest != record.head.prev {
        return Err(Refusal::Diverged);
    }
    Ok(Position {
        seq: next,
        prev: digest,
        epoch: record.epoch,
        writer: record.writer,
        ..record.head
    })
}

fn later(now: Timestamp, milliseconds: u64) -> Timestamp {
    Timestamp(now.0.saturating_add(milliseconds))
}
