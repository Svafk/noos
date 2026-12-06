//! One runtime instance: its journal on Stoolap, its lease, its calls to the
//! testbed, and the two halves of a migration (PAS-0003).
//!
//! [`run`] is the source: it deploys the agent, runs the plan to the
//! migration point, and performs steps 2 to 6. [`receive`] is the
//! destination: it performs steps 7 to 14 and runs the plan to its end.

use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use enterprise_procurement::{Entry, Next, Point, next_action};
use pas_conformance_testbed::wire::{self, Call, Client, Decision, Failure as ErpFailure, Reply};
use pas_journal::chain::MAX_ENTRY_LEN;
use pas_journal::entry::Body;
use pas_journal::envelope::Signer;
use pas_journal::journal::{Appended, Journal};
use pas_journal::store::Store;
use pas_lease::authority::{MAX_CERTIFICATE_LEN, Outcome, Record};
use pas_lease::gateway::{CredentialRequest, GatewayId};
use pas_lease::holder::Holder;
use pas_lease::request::{Disposition, Entries, Grants, Instance, Operation, Request};
use pas_migration::{Absent, Decision as Reconcile};
use pas_model::codec::{decode_strict, encode};
use pas_model::effect::{Message, ResultStatus, ToolCall, ToolResult};
use pas_model::memory::Fact;
use pas_model::task::StepId;
use pas_model::{AgentId, EffectClass, IdempotencyKey, State, Timestamp, Value};
use pas_package::records::{Decoded, decode, records};
use pas_package::{Contents, Destination, Expect};
use pas_storage_stoolap::StoolapStore;

use crate::files::{Accepted, write_atomic};
use crate::keys::{Keys, OsRng, PDF, genesis, sha256, source};
use crate::scenario;

/// Why a node stopped before the end.
#[derive(Debug)]
pub enum Failure {
    /// The package was refused (PAS-0002 §7 or PAS-0003 step 9).
    Refused(String),
    /// A person must decide before the agent can go on: an approval is
    /// pending or denied, or an effect needs a human.
    NeedsHuman(String),
    /// The lease authority refused a request.
    Authority(wire::Refused),
    /// Anything else: storage, the connection, an unexpected answer.
    Other(String),
}

impl Failure {
    /// The exit status of `pas-node` for this failure.
    pub const fn code(&self) -> u8 {
        match self {
            Failure::Other(_) => 1,
            Failure::Refused(_) => 2,
            Failure::NeedsHuman(_) => 3,
            Failure::Authority(_) => 4,
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failure::Refused(why) => write!(f, "package refused: {why}"),
            Failure::NeedsHuman(why) => write!(f, "needs a human: {why}"),
            Failure::Authority(refused) => write!(f, "lease authority refused: {refused:?}"),
            Failure::Other(why) => f.write_str(why),
        }
    }
}

/// A failure of `context`, for `map_err`.
fn fail<E: fmt::Debug>(context: &'static str) -> impl FnOnce(E) -> Failure {
    move |error| Failure::Other(format!("{context}: {error:?}"))
}

/// What every node is configured with.
#[derive(Debug, Clone)]
pub struct Config {
    /// The node's own directory: its journal, its state, the package it
    /// received and what it accepted.
    pub dir: PathBuf,
    /// The public key of the lease authority.
    pub authority: [u8; 32],
    /// The gateway in front of the ERP.
    pub gateway: GatewayId,
    /// This instance.
    pub instance: Instance,
}

impl Config {
    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }
}

/// Where the source stops to migrate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrateAt {
    /// After the budget check and the model's assessment, before the
    /// approval is asked for.
    BeforeApproval,
    /// After the approval was asked for, while it is pending.
    AwaitingApproval,
    /// After the submission's intent, when its answer was lost.
    DuringSubmission,
}

impl MigrateAt {
    /// The point by its name in the example (`Point::name`).
    pub fn from_name(name: &str) -> Option<Self> {
        [
            (Point::BeforeApproval, Self::BeforeApproval),
            (Point::AwaitingApproval, Self::AwaitingApproval),
            (Point::DuringSubmission, Self::DuringSubmission),
        ]
        .into_iter()
        .find(|(point, _)| point.name() == name)
        .map(|(_, at)| at)
    }
}

/// How a run of the plan ended without failing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ended {
    Finished,
    MigrationPoint,
}

/// The answer to an ERP call.
enum Answer {
    Value(Value),
    Lost,
}

/// A running instance of the agent.
pub struct Node<R, W> {
    client: Client<R, W>,
    config: Config,
    journal: Journal<StoolapStore>,
    state: State,
    signer: SigningKey,
    holder: Option<Holder>,
    scratch: Vec<u8>,
    out: Vec<u8>,
}

impl<R: Read, W: Write> Node<R, W> {
    fn agent(&self) -> AgentId {
        self.journal.position().journal
    }

    fn call(&mut self, call: &Call) -> Result<Reply, Failure> {
        self.client.call(call).map_err(fail("testbed"))
    }

    fn now(&mut self) -> Result<Timestamp, Failure> {
        match self.call(&Call::Now)? {
            Reply::Now(now) => Ok(now),
            reply => Err(Failure::Other(format!("time: {reply:?}"))),
        }
    }

    fn inspect(&mut self) -> Result<Record, Failure> {
        let agent = self.agent();
        match self.call(&Call::Inspect(agent))? {
            Reply::Record(Some(record)) => Ok(record),
            reply => Err(Failure::Other(format!("lease record: {reply:?}"))),
        }
    }

    /// Signs and submits a lease request in `epoch`, sent at `at`.
    fn lease(
        &mut self,
        epoch: u64,
        at: Timestamp,
        operation: Operation<'_>,
    ) -> Result<(Outcome, Vec<u8>), Failure> {
        let request = Request {
            journal: self.agent(),
            epoch,
            at,
            operation,
        };
        let mut signed = vec![0u8; MAX_ENTRY_LEN * 4];
        let length = request
            .seal(&self.signer, &mut self.scratch, &mut signed)
            .map_err(fail("lease request"))?;
        signed.truncate(length);
        match self.call(&Call::Lease(signed))? {
            Reply::Accepted {
                outcome,
                certificate,
            } => Ok((outcome, certificate)),
            Reply::Refused(refused) => Err(Failure::Authority(refused)),
            reply => Err(Failure::Other(format!("lease: {reply:?}"))),
        }
    }

    /// Takes the lease in the journal's epoch (PAS-0003 step 10, and the
    /// first activation of the agent).
    fn activate(&mut self) -> Result<(), Failure> {
        let epoch = self.journal.position().epoch;
        let instance = self.config.instance;
        let at = self.now()?;
        match self.lease(epoch, at, Operation::Activate { instance })? {
            (Outcome::Activated { expires }, _) => {
                let term = expires.0.saturating_sub(at.0);
                self.holder = Some(Holder::activated(
                    self.agent(),
                    epoch,
                    instance,
                    term,
                    term / 10,
                    at,
                ));
                Ok(())
            }
            (outcome, _) => Err(Failure::Other(format!("activation: {outcome:?}"))),
        }
    }

    /// The signed entries after the authority's head.
    fn since_authority(&mut self) -> Result<Vec<Vec<u8>>, Failure> {
        let head = self.inspect()?.head;
        let end = self.journal.position().seq;
        let mut buffer = vec![0u8; MAX_ENTRY_LEN];
        (head.seq..end)
            .map(|seq| {
                self.journal
                    .store()
                    .read(seq, &mut buffer)
                    .map_err(fail("read"))?
                    .map(<[u8]>::to_vec)
                    .ok_or_else(|| Failure::Other(format!("entry {seq} missing")))
            })
            .collect()
    }

    /// Reports the entries since the authority's head and extends the
    /// lease (ownership §4.1): before every call, so that the authority's
    /// head holds the call's intent.
    fn renew(&mut self) -> Result<(), Failure> {
        let holder = self
            .holder
            .ok_or_else(|| Failure::Other("no lease".into()))?;
        let entries = self.since_authority()?;
        let list: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
        let at = self.now()?;
        let operation = Operation::Renew {
            instance: holder.instance(),
            entries: Entries::List(&list),
        };
        match self.lease(holder.epoch(), at, operation)? {
            (Outcome::Renewed { .. }, _) => {
                if let Some(holder) = &mut self.holder {
                    holder.renewed(at);
                }
                Ok(())
            }
            (outcome, _) => Err(Failure::Other(format!("renewal: {outcome:?}"))),
        }
    }

    fn append(&mut self, at: Timestamp, body: Body<'_>) -> Result<Appended, Failure> {
        self.journal
            .append(&self.signer, at, body, &mut self.scratch, &mut self.out)
            .map_err(fail("append"))
    }

    fn say(&mut self, message: &Message) -> Result<u64, Failure> {
        let at = self.now()?;
        let content = encode(message);
        Ok(self.append(at, Body::Message(&content))?.seq)
    }

    fn intent(
        &mut self,
        key: IdempotencyKey,
        class: EffectClass,
        call: &ToolCall,
    ) -> Result<(), Failure> {
        let at = self.now()?;
        let content = encode(call);
        let seq = self
            .append(
                at,
                Body::ActionIntent {
                    key,
                    class,
                    call: &content,
                },
            )?
            .seq;
        scenario::on_intent(&mut self.state, seq, key, class, call);
        Ok(())
    }

    /// Journals the result of the open intent under `key`.
    fn result(&mut self, key: IdempotencyKey, value: Value) -> Result<(), Failure> {
        let open = *self
            .journal
            .open_intents()
            .as_slice()
            .iter()
            .find(|intent| intent.key == key)
            .ok_or_else(|| Failure::Other("a result without an open intent".into()))?;
        let at = self.now()?;
        let content = encode(&ToolResult {
            status: ResultStatus::Succeeded,
            value: value.clone(),
            artefacts: vec![],
        });
        let seq = self
            .append(
                at,
                Body::ActionResult {
                    key,
                    intent: open.seq,
                    intent_digest: open.digest,
                    result: &content,
                },
            )?
            .seq;
        scenario::on_result(&mut self.state, seq, key, &value, at);
        Ok(())
    }

    /// Makes `call` under `key` through the gateway. The lease is renewed
    /// first, and an effect other than a pure read is started only while
    /// the holder may act (ownership §6.1).
    fn erp(
        &mut self,
        key: IdempotencyKey,
        class: EffectClass,
        call: &ToolCall,
    ) -> Result<Answer, Failure> {
        self.renew()?;
        let holder = self
            .holder
            .ok_or_else(|| Failure::Other("no lease".into()))?;
        let now = self.now()?;
        if class != EffectClass::PureRead && !holder.may_act(now) {
            return Err(Failure::Other("the lease is about to expire".into()));
        }
        let request = CredentialRequest {
            journal: self.agent(),
            epoch: holder.epoch(),
            instance: holder.instance(),
            key,
            nonce: crate::keys::random16(),
            gateway: self.config.gateway,
        };
        let mut credential = vec![0u8; 512];
        let length = request
            .seal(&self.signer, &mut credential)
            .map_err(fail("credential"))?;
        credential.truncate(length);
        let reply = self.call(&Call::Erp {
            credential,
            call: encode(call),
        })?;
        match reply {
            Reply::Result(bytes) => Ok(Answer::Value(
                decode_strict::<Value>(&bytes).map_err(fail("result"))?,
            )),
            Reply::Failed(ErpFailure::Lost) => Ok(Answer::Lost),
            Reply::Failed(failure) => Err(Failure::Other(format!("ERP: {failure:?}"))),
            reply => Err(Failure::Other(format!("ERP: {reply:?}"))),
        }
    }

    /// The model's assessment after the budget check.
    fn assess(&mut self) -> Result<(), Failure> {
        let (message, fact) = scenario::assessment();
        let said = self.say(&message)?;
        scenario::on_entry(&mut self.state, said);
        // The fact is stamped into the state first, so that the signed
        // content is the fact the state records.
        let recorded = self.journal.position().seq;
        scenario::on_assessment(&mut self.state, said, recorded, fact);
        let stamped: &Fact = self
            .state
            .memory
            .facts
            .last()
            .ok_or_else(|| Failure::Other("fact".into()))?;
        let content = encode(stamped);
        let at = self.now()?;
        self.append(at, Body::MemoryFact(&content))?;
        Ok(())
    }

    /// Makes the call of `step` and journals its result.
    fn make_call(
        &mut self,
        step: StepId,
        stop: Option<MigrateAt>,
    ) -> Result<Option<Ended>, Failure> {
        let (key, class, call) = scenario::call_for(step)
            .ok_or_else(|| Failure::Other(format!("no call for step {}", step.0)))?;
        self.intent(key, class, &call)?;
        match self.erp(key, class, &call)? {
            Answer::Value(value) => {
                if stop == Some(MigrateAt::DuringSubmission)
                    && step == enterprise_procurement::SUBMIT_STEP
                {
                    return Err(Failure::Other(
                        "the submission was answered: the migration point passed".into(),
                    ));
                }
                let budget = call.tool.0 == "erp.budget.read";
                self.result(key, value)?;
                if budget {
                    self.assess()?;
                }
                Ok(None)
            }
            Answer::Lost if stop == Some(MigrateAt::DuringSubmission) => {
                Ok(Some(Ended::MigrationPoint))
            }
            Answer::Lost => Err(Failure::Other("an ERP answer was lost".into())),
        }
    }

    /// Runs the plan until it is finished or, with `stop`, until the
    /// migration point.
    fn drive(&mut self, stop: Option<MigrateAt>) -> Result<Ended, Failure> {
        loop {
            match next_action(&self.state) {
                Next::Finished => return Ok(Ended::Finished),
                Next::Call { step } => {
                    if let Some(ended) = self.make_call(step, stop)? {
                        return Ok(ended);
                    }
                }
                Next::RequestApproval { of } => {
                    if stop == Some(MigrateAt::BeforeApproval) {
                        return Ok(Ended::MigrationPoint);
                    }
                    let seq = self.say(&scenario::approval_request())?;
                    scenario::on_approval_requested(&mut self.state, seq, of);
                }
                Next::Wait { approval } => {
                    let pending = self
                        .state
                        .execution
                        .approvals
                        .iter()
                        .find(|a| a.id == approval)
                        .map(|a| (a.step, a.call.digest()))
                        .ok_or_else(|| Failure::Other("approval".into()))?;
                    match self.call(&Call::Approve {
                        step: pending.0.0,
                        call: pending.1,
                    })? {
                        Reply::Decision(Decision::Pending) => {
                            if stop == Some(MigrateAt::AwaitingApproval) {
                                return Ok(Ended::MigrationPoint);
                            }
                            return Err(Failure::NeedsHuman("the approval is pending".into()));
                        }
                        Reply::Decision(Decision::Granted(approver)) => {
                            let seq = self.say(&scenario::approval_answer(&approver))?;
                            scenario::on_approval_granted(&mut self.state, seq, pending.0);
                        }
                        Reply::Decision(Decision::Denied(approver)) => {
                            return Err(Failure::NeedsHuman(format!("denied by {approver}")));
                        }
                        reply => return Err(Failure::Other(format!("approval: {reply:?}"))),
                    }
                }
                Next::Reconcile { key, decision } => self.reconcile_one(key, decision)?,
                Next::Decide { step } => {
                    return Err(Failure::NeedsHuman(format!(
                        "step {} needs a model, and there is none",
                        step.0
                    )));
                }
                Next::Stop => return Err(Failure::NeedsHuman("the plan stopped".into())),
            }
        }
    }

    /// Reconciles the open intent under `key` (PAS-0003 step 13).
    fn reconcile_one(&mut self, key: IdempotencyKey, decision: Reconcile) -> Result<(), Failure> {
        let effect = self
            .state
            .transactions
            .effects
            .iter()
            .rev()
            .find(|effect| effect.key == key)
            .cloned()
            .ok_or_else(|| Failure::Other("an open intent the state does not hold".into()))?;
        let call = effect
            .step
            .and_then(scenario::call_for)
            .map(|(_, _, call)| call)
            .filter(|call| call.digest() == effect.call)
            .ok_or_else(|| Failure::NeedsHuman("an open intent of an unknown call".into()))?;
        let resend = match decision {
            Reconcile::Repeat => true,
            Reconcile::NeedsHuman => {
                return Err(Failure::NeedsHuman(format!("effect {key:?}")));
            }
            Reconcile::LookUp { if_absent } => match self.call(&Call::Lookup(key))? {
                Reply::Found(Some(bytes)) => {
                    let value = decode_strict::<Value>(&bytes).map_err(fail("lookup"))?;
                    self.result(key, value)?;
                    false
                }
                Reply::Found(None) if if_absent == Absent::Resend => true,
                Reply::Found(None) => {
                    return Err(Failure::NeedsHuman(format!("effect {key:?} not found")));
                }
                reply => return Err(Failure::Other(format!("lookup: {reply:?}"))),
            },
        };
        if resend {
            match self.erp(key, effect.class, &call)? {
                Answer::Value(value) => self.result(key, value)?,
                Answer::Lost => return Err(Failure::Other("an ERP answer was lost".into())),
            }
        }
        Ok(())
    }

    /// Every signed entry of the journal, from the first.
    fn entries(&self) -> Result<Vec<Vec<u8>>, Failure> {
        let mut buffer = vec![0u8; MAX_ENTRY_LEN];
        (0..self.journal.position().seq)
            .map(|seq| {
                self.journal
                    .store()
                    .read(seq, &mut buffer)
                    .map_err(fail("read"))?
                    .map(<[u8]>::to_vec)
                    .ok_or_else(|| Failure::Other(format!("entry {seq} missing")))
            })
            .collect()
    }

    /// Checks the state against itself and against the journal it was
    /// built from (PAS-0001 §5 and §6).
    fn check(&self) -> Result<(), Failure> {
        self.state.check().map_err(fail("state"))?;
        let mut position = genesis(self.config.authority);
        let mut decoded: Vec<Decoded> = Vec::new();
        for bytes in self.entries()? {
            let sealed = position.accept(&bytes).map_err(fail("journal"))?;
            decoded.push(decode(&sealed).map_err(fail("content"))?);
        }
        self.state
            .agrees_with(&records(&decoded))
            .map_err(fail("agreement"))
    }

    fn save_state(&self) -> Result<(), Failure> {
        write_atomic(&self.config.path("state"), &self.state.to_bytes()).map_err(fail("state file"))
    }

    /// Steps 2 to 6 of PAS-0003: the checkpoint, the lease transfer, the
    /// handover at the authority, and the sealed package written to
    /// `package`. Returns the epoch the handover moved to.
    fn migrate(&mut self, destination: &Destination, package: &Path) -> Result<u64, Failure> {
        let state = self.state.to_bytes();
        self.save_state()?;
        let epoch = self.journal.position().epoch;
        let at = self.now()?;
        let suspended = pas_migration::suspend(
            &mut self.journal,
            &self.signer,
            at,
            &state,
            destination.signing,
            &mut self.scratch,
            &mut self.out,
        )
        .map_err(fail("suspend"))?;

        let holder = self
            .holder
            .ok_or_else(|| Failure::Other("no lease".into()))?;
        let entries = self.since_authority()?;
        let list: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
        let at = self.now()?;
        let account: Vec<(u32, Disposition)> =
            pas_migration::rebind(&self.state.capabilities.grants, at)
                .into_iter()
                .map(|(id, disposition)| (id.0, disposition))
                .collect();
        let operation = Operation::BeginHandover {
            instance: holder.instance(),
            entries: Entries::List(&list),
            grants: Grants::List(&account),
        };
        match self.lease(epoch, at, operation)? {
            (Outcome::HandoverBegun { .. }, _) => {}
            (outcome, _) => return Err(Failure::Other(format!("handover: {outcome:?}"))),
        }

        let journal = self.entries()?;
        let journal: Vec<&[u8]> = journal.iter().map(Vec::as_slice).collect();
        let artefacts = [(sha256(PDF), PDF)];
        let contents = Contents {
            genesis: genesis(self.config.authority),
            state: &state,
            checkpoint: suspended.checkpoint,
            journal: &journal,
            artefacts: &artefacts,
            extensions: &[],
            created_at: at.0,
        };
        let sealed = pas_package::seal(&contents, &self.signer, destination, &mut OsRng)
            .map_err(fail("seal"))?;
        write_atomic(package, &sealed).map_err(fail("package file"))?;
        Ok(suspended.head.epoch)
    }

    /// The source takes the lease back after a handover that no instance
    /// took up (ownership §4.3): the certified transfer is journaled and
    /// reported with the first renewal.
    fn abort(&mut self, epoch: u64) -> Result<(), Failure> {
        let holder = self
            .holder
            .ok_or_else(|| Failure::Other("no lease".into()))?;
        let at = self.now()?;
        let operation = Operation::Abort {
            instance: holder.instance(),
        };
        let (epoch, certificate) = match self.lease(epoch, at, operation)? {
            (Outcome::Aborted { epoch, .. }, certificate) => (epoch, certificate),
            (outcome, _) => return Err(Failure::Other(format!("abort: {outcome:?}"))),
        };
        if certificate.len() > MAX_CERTIFICATE_LEN {
            return Err(Failure::Other("certificate too long".into()));
        }
        let to = Signer::public_key(&self.signer);
        let at = self.now()?;
        self.append(
            at,
            Body::CertifiedTransfer {
                to,
                epoch,
                certificate: &certificate,
            },
        )?;
        if let Some(holder) = &mut self.holder {
            holder.aborted(epoch, at);
        }
        self.renew()
    }
}

fn open_store(path: &Path) -> Result<StoolapStore, Failure> {
    fs::create_dir_all(path).map_err(fail("journal directory"))?;
    StoolapStore::open(path).map_err(fail("journal store"))
}

/// How a source run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ran {
    /// The package is written; the source is fenced.
    Migrated,
    /// The handover was aborted, and the source finished the plan itself.
    AbortedAndFinished,
}

/// The source: deploys the agent in an empty directory, runs the plan to
/// `at`, and migrates it to `destination` through the package file
/// `package`. With `abort`, it then aborts the handover and finishes the
/// plan itself.
pub fn run<R: Read, W: Write>(
    client: Client<R, W>,
    config: Config,
    at: MigrateAt,
    destination: &Destination,
    package: &Path,
    abort: bool,
) -> Result<Ran, Failure> {
    fs::create_dir_all(&config.dir).map_err(fail("directory"))?;
    let store = open_store(&config.path("journal"))?;
    let journal = Journal::create(store, genesis(config.authority)).map_err(fail("journal"))?;
    let mut node = Node {
        client,
        config,
        journal,
        state: scenario::deployment_state(),
        signer: source(),
        holder: None,
        scratch: vec![0u8; MAX_ENTRY_LEN],
        out: vec![0u8; MAX_ENTRY_LEN],
    };
    node.deploy()?;
    node.activate()?;
    match node.drive(Some(at))? {
        Ended::MigrationPoint => {}
        Ended::Finished => {
            return Err(Failure::Other(
                "the plan finished before the migration point".into(),
            ));
        }
    }
    node.check()?;
    let epoch = node.migrate(destination, package)?;
    if !abort {
        return Ok(Ran::Migrated);
    }
    node.abort(epoch)?;
    node.resume()?;
    Ok(Ran::AbortedAndFinished)
}

impl<R: Read, W: Write> Node<R, W> {
    /// Writes the entries the agent is deployed with.
    fn deploy(&mut self) -> Result<(), Failure> {
        let created = self.state.identity.created_at;
        for (seq, entry) in (0u64..).zip(scenario::deployment_entries()) {
            let content = match &entry {
                Entry::Message(message) => encode(message),
                Entry::Fact(fact) => encode(fact),
                Entry::Grant(grant) => encode(grant),
                Entry::Other => Vec::new(),
                Entry::Intent { .. } | Entry::Result { .. } => {
                    return Err(Failure::Other("the deployment makes no calls".into()));
                }
            };
            let body = match &entry {
                Entry::Message(_) => Body::Message(&content),
                Entry::Fact(_) => Body::MemoryFact(&content),
                Entry::Grant(_) => Body::Grant(&content),
                _ => Body::SchemaDeclaration {
                    model: pas_model::SCHEMA_VERSION.into(),
                },
            };
            self.append(Timestamp(created.0 + seq * 1_000), body)?;
        }
        Ok(())
    }

    /// Reconciles every open intent (PAS-0003 step 13), then runs the plan
    /// to its end and checks and saves the final state.
    fn resume(&mut self) -> Result<(), Failure> {
        let open = pas_migration::reconcile(&self.state, self.journal.open_intents())
            .map_err(fail("reconcile"))?;
        for intent in open {
            self.reconcile_one(intent.key, intent.decision)?;
        }
        match self.drive(None)? {
            Ended::Finished => {}
            Ended::MigrationPoint => unreachable!("no migration point without a stop"),
        }
        self.check()?;
        self.save_state()
    }
}

/// How a destination run ended without failing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Received {
    /// The plan ran to its end.
    Finished,
    /// Asked to, the destination stopped once the acceptance record was
    /// journaled, before reporting it to the authority: the authority's head
    /// is still the package's, so the package can be presented again to the
    /// rules of step 9 (N-RPL-01, N-RBK-02).
    StoppedAfterAcceptance,
}

/// The destination: steps 7 to 14 of PAS-0003 for the package file
/// `package`, then the plan to its end. With `stop_after_acceptance`, it
/// stops after step 11's entry, before the renewal that reports it.
pub fn receive<R: Read, W: Write>(
    client: Client<R, W>,
    config: Config,
    keys: &Keys,
    package: &Path,
    stop_after_acceptance: bool,
) -> Result<Received, Failure> {
    // Step 7: the bytes are kept before anything is done with them.
    fs::create_dir_all(&config.dir).map_err(fail("directory"))?;
    let bytes = fs::read(package).map_err(fail("package file"))?;
    let kept = config.path("package");
    write_atomic(&kept, &bytes).map_err(fail("package copy"))?;

    let mut client = client;
    let agent = genesis(config.authority).journal;
    let record = match client
        .call(&Call::Inspect(agent))
        .map_err(fail("testbed"))?
    {
        Reply::Record(Some(record)) => record,
        reply => return Err(Failure::Other(format!("lease record: {reply:?}"))),
    };

    // Steps 8 and 9.
    let accepted_path = config.path("accepted");
    let mut accepted = Accepted::load(&accepted_path).map_err(fail("accepted record"))?;
    let expect = Expect {
        genesis: genesis(config.authority),
        me: keys.destination,
        known: Some(record.head.with_authority(config.authority)),
    };
    let verified = pas_migration::accept(
        &bytes,
        &keys.secret,
        &expect,
        &pas_migration::Accepted {
            highest_epoch: accepted.highest_epoch,
            packages: &accepted.packages,
        },
    )
    .map_err(|error| Failure::Refused(format!("{error:?}")))?;

    // Step 10: an import that stopped half way leaves a store that is not
    // empty; it is started again from the package kept in step 7.
    let path = config.path("journal");
    let mut buffer = vec![0u8; MAX_ENTRY_LEN];
    let head = verified.manifest.head;
    let imported = pas_migration::import(
        open_store(&path)?,
        genesis(config.authority),
        &verified.journal,
        &head,
        &mut buffer,
    );
    let journal = match imported {
        Ok(journal) => journal,
        Err(pas_journal::journal::Error::NotEmpty) => {
            fs::remove_dir_all(&path).map_err(fail("journal directory"))?;
            pas_migration::import(
                open_store(&path)?,
                genesis(config.authority),
                &verified.journal,
                &head,
                &mut buffer,
            )
            .map_err(fail("import"))?
        }
        Err(error) => return Err(fail("import")(error)),
    };
    let package_id = verified.manifest.package_id;
    let mut node = Node {
        client,
        config,
        journal,
        state: verified.state,
        signer: keys.signer.clone(),
        holder: None,
        scratch: vec![0u8; MAX_ENTRY_LEN],
        out: vec![0u8; MAX_ENTRY_LEN],
    };
    node.activate()?;
    accepted
        .record(&accepted_path, package_id, head.epoch)
        .map_err(fail("accepted record"))?;

    // Step 11: the acceptance record, reported with the next renewal.
    let seq = node.say(&scenario::acceptance(&package_id))?;
    scenario::on_entry(&mut node.state, seq);
    if stop_after_acceptance {
        return Ok(Received::StoppedAfterAcceptance);
    }
    node.renew()?;

    // Step 12: a grant that does not carry over waits for a person.
    let now = node.now()?;
    if let Some((id, _)) = pas_migration::rebind(&node.state.capabilities.grants, now)
        .into_iter()
        .find(|(_, disposition)| *disposition != Disposition::Carried)
    {
        return Err(Failure::NeedsHuman(format!("grant {} ended", id.0)));
    }

    // Steps 13 and 14.
    node.resume()?;
    Ok(Received::Finished)
}
