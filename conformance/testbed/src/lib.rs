//! The world around two runtimes in a migration test: the parties that the
//! catalogue requires to sit outside the runtime (`conformance/catalog.md`,
//! Limits).
//!
//! - The lease authority, `pas_lease::authority::Authority`.
//! - The fencing gateway, `pas_lease::gateway::Gateway`, in front of every
//!   ERP call.
//! - A fake ERP that makes each write once per idempotency key and answers
//!   lookups by key.
//! - The effect ledger: every call the ERP made. It is the only count a
//!   test relies on.
//! - An approver that grants only when the test tells it to.
//! - A scripted model: it says only what the test queued, and nothing once
//!   the queue is empty.
//! - What the environment offers under a capability, which a destination
//!   may take only as far as its carried grant reaches (PAS-0003 §5).
//! - One clock. The authority, the gateway and the nodes read the time from
//!   it, so `Holder::may_act` in a node and the gateway's check of expiry
//!   agree.
//!
//! The test process holds a [`Testbed`] and serves each node over the
//! node's stdin and stdout with [`serve`]; a node talks to it with
//! [`wire::Client`].

use std::collections::{BTreeMap, VecDeque};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use ed25519_dalek::SigningKey;
use pas_journal::envelope::Unverified;
use pas_lease::authority::{self, MAX_CERTIFICATE_LEN, Outcome};
use pas_lease::gateway::{CredentialRequest, Denial, Gateway, GatewayId};
use pas_model::authority::Grant;
use pas_model::effect::ToolCall;
use pas_model::{Digest, IdempotencyKey, Timestamp, Value, codec, decode_strict};

pub mod wire;

use wire::{Call, Decision, Denied, Failure, Refused, Reply, Said};

/// The authority of the testbed: up to four agents.
pub type Authority = authority::Authority<SigningKey, 4>;

/// The gateway of the testbed: up to four agents, 256 requests per epoch.
pub type Fence = Gateway<4, 256>;

/// The testbed's clock, in milliseconds. Clones share the time.
#[derive(Debug, Clone, Default)]
pub struct Clock(Arc<AtomicU64>);

impl Clock {
    /// A clock that reads `start`.
    pub fn new(start: u64) -> Self {
        Self(Arc::new(AtomicU64::new(start)))
    }

    /// The time now.
    pub fn now(&self) -> Timestamp {
        Timestamp(self.0.load(Ordering::SeqCst))
    }

    /// Sets the time. The clock does not go back.
    pub fn set(&self, now: u64) {
        self.0.fetch_max(now, Ordering::SeqCst);
    }

    /// Moves the time on by `milliseconds`.
    pub fn advance(&self, milliseconds: u64) {
        self.0.fetch_add(milliseconds, Ordering::SeqCst);
    }
}

/// One call the ERP made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Effect {
    /// The tool.
    pub tool: String,
    /// The key it was made under.
    pub key: IdempotencyKey,
    /// The digest of the call.
    pub call: Digest,
    /// Whether it changed the ERP; a read did not.
    pub write: bool,
    /// When, by the testbed's clock.
    pub at: Timestamp,
}

/// What goes wrong with the next write, once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// The ERP makes the call, and the answer is lost.
    LoseReply,
    /// The call never reaches the ERP.
    NeverArrives,
}

/// A fake ERP. A read returns a fixed value. A write is made once per
/// idempotency key: the same call again returns the first result without
/// another effect, and another call under the same key is refused.
#[derive(Debug, Clone, Default)]
pub struct Erp {
    reads: BTreeMap<String, Value>,
    writes: BTreeMap<String, Value>,
    made: BTreeMap<IdempotencyKey, (Digest, Value)>,
    ledger: Vec<Effect>,
    fault: Option<Fault>,
    read_errors: BTreeMap<String, String>,
    lookup_fails: bool,
    lookups: usize,
    offers: BTreeMap<String, Grant>,
    offered: Vec<String>,
}

impl Erp {
    /// An ERP with no tools.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a read tool that returns `value`.
    pub fn read(mut self, tool: &str, value: Value) -> Self {
        self.reads.insert(tool.into(), value);
        self
    }

    /// Adds a write tool whose effect returns `result`.
    pub fn write(mut self, tool: &str, result: Value) -> Self {
        self.writes.insert(tool.into(), result);
        self
    }

    /// Makes the next write fail with `fault`.
    pub fn fail_next_write(&mut self, fault: Fault) {
        self.fault = Some(fault);
    }

    /// Makes the next read of `tool` answer with the error `text`, once.
    /// The read is made, and is in the ledger.
    pub fn fail_read(&mut self, tool: &str, text: &str) {
        self.read_errors.insert(tool.into(), text.into());
    }

    /// Makes the next lookup fail: it cannot be answered, once.
    pub fn fail_next_lookup(&mut self) {
        self.lookup_fails = true;
    }

    /// How many lookups were asked, answered or not.
    pub const fn lookups(&self) -> usize {
        self.lookups
    }

    /// What the environment offers under `grant.capability`: `grant`, as
    /// the issuer would give it to whoever holds the lease now.
    pub fn offer(mut self, grant: Grant) -> Self {
        self.offers.insert(grant.capability.clone(), grant);
        self
    }

    /// Every capability an offer was asked for, in order.
    pub fn offered(&self) -> &[String] {
        &self.offered
    }

    /// Every call the ERP made, in order.
    pub fn ledger(&self) -> &[Effect] {
        &self.ledger
    }

    /// How many writes of `tool` the ERP made.
    pub fn writes_of(&self, tool: &str) -> usize {
        self.ledger
            .iter()
            .filter(|effect| effect.write && effect.tool == tool)
            .count()
    }

    /// The result of the write made under `key`, if one was.
    pub fn lookup(&self, key: &IdempotencyKey) -> Option<&Value> {
        self.made.get(key).map(|(_, result)| result)
    }

    /// Answers a node's lookup under `key`, or fails if told to.
    fn look_up(&mut self, key: &IdempotencyKey) -> Result<Option<Value>, Failure> {
        self.lookups += 1;
        if core::mem::take(&mut self.lookup_fails) {
            return Err(Failure::Lost);
        }
        Ok(self.lookup(key).cloned())
    }

    /// Answers a node's question about what is offered under `capability`.
    fn offer_for(&mut self, capability: &str) -> Option<Grant> {
        self.offered.push(capability.into());
        self.offers.get(capability).cloned()
    }

    /// Makes `call` under `key` at `now`.
    pub fn call(
        &mut self,
        key: IdempotencyKey,
        call: &ToolCall,
        now: Timestamp,
    ) -> Result<Value, Failure> {
        let tool = call.tool.0.as_str();
        let digest = call.digest();
        if let Some(value) = self.reads.get(tool) {
            self.ledger.push(Effect {
                tool: tool.into(),
                key,
                call: digest,
                write: false,
                at: now,
            });
            if let Some(error) = self.read_errors.remove(tool) {
                return Err(Failure::Tool(error));
            }
            return Ok(value.clone());
        }
        let result = self.writes.get(tool).ok_or(Failure::UnknownTool)?.clone();
        if let Some((made, result)) = self.made.get(&key) {
            return if *made == digest {
                Ok(result.clone())
            } else {
                Err(Failure::KeyReused)
            };
        }
        if self.fault == Some(Fault::NeverArrives) {
            self.fault = None;
            return Err(Failure::Lost);
        }
        self.made.insert(key, (digest, result.clone()));
        self.ledger.push(Effect {
            tool: tool.into(),
            key,
            call: digest,
            write: true,
            at: now,
        });
        if self.fault.take() == Some(Fault::LoseReply) {
            return Err(Failure::Lost);
        }
        Ok(result)
    }
}

/// A human approver who decides only when the test says so. A decision is
/// final: asked again about the same call, the approver gives the same
/// answer, whatever it was told since.
#[derive(Debug, Clone)]
pub struct Approver {
    name: String,
    answer: Option<bool>,
    decided: Vec<(u32, Digest, bool)>,
    asked: Vec<(u32, Digest)>,
}

impl Approver {
    /// An approver called `name`, who has not decided anything.
    pub fn new(name: &str) -> Self {
        Self {
            name: name.into(),
            answer: None,
            decided: Vec::new(),
            asked: Vec::new(),
        }
    }

    /// Every question asked, in order, including those asked again.
    pub fn asked(&self) -> &[(u32, Digest)] {
        &self.asked
    }

    /// From now on, grants every request.
    pub fn grant(&mut self) {
        self.answer = Some(true);
    }

    /// From now on, denies every request.
    pub fn deny(&mut self) {
        self.answer = Some(false);
    }

    /// Every decision given, once per call: the step, the call's digest,
    /// and whether it was granted.
    pub fn decided(&self) -> &[(u32, Digest, bool)] {
        &self.decided
    }

    fn ask(&mut self, step: u32, call: Digest) -> Decision {
        self.asked.push((step, call));
        let before = self
            .decided
            .iter()
            .find(|(s, c, _)| *s == step && *c == call)
            .map(|(_, _, granted)| *granted);
        let granted = match (before, self.answer) {
            (Some(granted), _) => granted,
            (None, None) => return Decision::Pending,
            (None, Some(granted)) => {
                self.decided.push((step, call, granted));
                granted
            }
        };
        if granted {
            Decision::Granted(self.name.clone())
        } else {
            Decision::Denied(self.name.clone())
        }
    }
}

/// A scripted model. It answers from a queue the test fills, in order, and
/// says nothing once the queue is empty: it never makes text up.
#[derive(Debug, Clone, Default)]
pub struct Model {
    script: VecDeque<Said>,
    asked: Vec<(u32, Vec<u64>)>,
}

impl Model {
    /// A model with nothing to say.
    pub fn new() -> Self {
        Self::default()
    }

    /// Queues what the model says when it is next asked.
    pub fn say(&mut self, said: Said) {
        self.script.push_back(said);
    }

    /// Every question asked, in order: the step and the ids of the facts
    /// the node gave the model.
    pub fn asked(&self) -> &[(u32, Vec<u64>)] {
        &self.asked
    }

    fn ask(&mut self, step: u32, facts: &[u64]) -> Reply {
        self.asked.push((step, facts.to_vec()));
        self.script.pop_front().map_or(Reply::Silent, Reply::Said)
    }
}

/// The world of one test.
#[derive(Debug)]
pub struct Testbed {
    /// The lease authority.
    pub authority: Authority,
    /// The gateway in front of the ERP.
    pub gateway: Fence,
    /// The ERP.
    pub erp: Erp,
    /// The approver.
    pub approver: Approver,
    /// The model, which starts with nothing to say.
    pub model: Model,
    clock: Clock,
}

impl Testbed {
    /// A testbed whose authority, gateway with id `gateway`, ERP and
    /// approver all read the time from `clock`.
    pub fn new(
        authority: Authority,
        gateway: GatewayId,
        erp: Erp,
        approver: Approver,
        clock: Clock,
    ) -> Self {
        Self {
            authority,
            gateway: Fence::new(gateway),
            erp,
            approver,
            model: Model::new(),
            clock,
        }
    }

    /// The clock.
    pub fn clock(&self) -> &Clock {
        &self.clock
    }

    /// A copy of this world with a clock of its own at the same time: from
    /// here on, what happens in one does not happen in the other.
    pub fn fork(&self) -> Self {
        Self {
            authority: self.authority.clone(),
            gateway: self.gateway.clone(),
            erp: self.erp.clone(),
            approver: self.approver.clone(),
            model: self.model.clone(),
            clock: Clock::new(self.clock.now().0),
        }
    }

    /// Answers one call.
    pub fn handle(&mut self, call: &Call) -> Reply {
        let now = self.clock.now();
        match call {
            Call::Now => Reply::Now(now),
            Call::Lease(request) => {
                let mut out = [0u8; MAX_CERTIFICATE_LEN];
                match self.authority.submit(request, now, &mut out) {
                    Ok(outcome) => {
                        let certificate = match outcome {
                            Outcome::Aborted { certificate, .. }
                            | Outcome::TakenOver { certificate, .. } => out[..certificate].to_vec(),
                            _ => Vec::new(),
                        };
                        Reply::Accepted {
                            outcome,
                            certificate,
                        }
                    }
                    Err(refusal) => Reply::Refused(Refused::from(&refusal)),
                }
            }
            Call::Inspect(agent) => Reply::Record(self.authority.inspect(agent).copied()),
            Call::Erp { credential, call } => match self.erp_call(credential, call, now) {
                Ok(result) => Reply::Result(codec::encode(&result)),
                Err(failure) => Reply::Failed(failure),
            },
            Call::Lookup(key) => match self.erp.look_up(key) {
                Ok(found) => Reply::Found(found.as_ref().map(codec::encode)),
                Err(failure) => Reply::Failed(failure),
            },
            Call::Approve { step, call } => Reply::Decision(self.approver.ask(*step, *call)),
            Call::Offer(capability) => {
                Reply::Offered(self.erp.offer_for(capability).as_ref().map(codec::encode))
            }
            Call::Model { step, facts } => self.model.ask(*step, facts),
            Call::Account(agent) => {
                Reply::Account(self.authority.account(agent).map(<[_]>::to_vec))
            }
        }
    }

    fn erp_call(
        &mut self,
        credential: &[u8],
        call: &[u8],
        now: Timestamp,
    ) -> Result<Value, Failure> {
        let denied = |denial: Denial| Failure::Denied(Denied::from(&denial));
        // A call that is not a call is refused before the gateway sees the
        // credential, so that it does not spend the credential's nonce.
        let call = decode_strict::<ToolCall>(call).map_err(|_| Failure::Malformed)?;
        // The gateway needs the record of the agent the request names.
        let journal = Unverified::parse(credential)
            .ok()
            .and_then(|unverified| CredentialRequest::decode(unverified.payload()).ok())
            .map(|request| request.journal);
        let record = journal.and_then(|journal| self.authority.inspect(&journal));
        let admitted = self
            .gateway
            .admit(credential, record, now)
            .map_err(denied)?;
        self.erp.call(admitted.key, &call, now)
    }
}

/// Answers the calls of one node until it closes the connection. The
/// testbed is locked for each call, so several nodes can be served at once.
pub fn serve(
    testbed: &Mutex<Testbed>,
    mut reader: impl Read,
    mut writer: impl Write,
) -> Result<(), wire::Error> {
    while let Some(frame) = wire::read_frame(&mut reader)? {
        let call = Call::decode(&frame)?;
        let reply = testbed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .handle(&call);
        wire::write_frame(&mut writer, &reply.encode())?;
    }
    Ok(())
}
