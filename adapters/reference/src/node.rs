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
use pas_conformance_testbed::wire::{
    self, Call, Client, Decision, Failure as ErpFailure, Reply, Said,
};
use pas_journal::chain::{MAX_ENTRY_LEN, Position};
use pas_journal::entry::Body;
use pas_journal::envelope::Signer;
use pas_journal::journal::{Appended, Journal};
use pas_journal::store::Store;
use pas_lease::authority::{MAX_CERTIFICATE_LEN, Outcome, Record, State as Lease};
use pas_lease::gateway::{CredentialRequest, GatewayId};
use pas_lease::holder::Holder;
use pas_lease::request::{Disposition, Entries, Grants, Instance, Operation, Request};
use pas_migration::{Absent, Decision as Reconcile};
use pas_model::authority::{Grant, GrantId};
use pas_model::codec::{decode_strict, encode};
use pas_model::effect::{Message, ResultStatus, ToolCall, ToolResult};
use pas_model::memory::Fact;
use pas_model::task::{Rule, StepId};
use pas_model::{AgentId, EffectClass, IdempotencyKey, JournalSeq, State, Timestamp, Value};
use pas_package::records::{Decoded, decode, records};
use pas_package::{Contents, Destination, Expect, Verified};
use pas_storage_stoolap::StoolapStore;

use crate::files::{Accepted, write_atomic};
use crate::keys::{Keys, OsRng, PDF, genesis, sha256, source};
use crate::scenario;

/// Why a node stopped before the end.
#[derive(Debug)]
pub enum Failure {
    /// The package was refused (PAS-0002 §7 or PAS-0003 step 9).
    Refused(pas_migration::accept::Error),
    /// A person must decide before the agent can go on: an approval is
    /// pending or denied, or an effect needs a human.
    NeedsHuman(String),
    /// The lease authority refused a request.
    Authority(wire::Refused),
    /// Started again, the node found that the lease has passed to another
    /// instance: it may not act for the agent (PAS-0003 §7).
    Superseded,
    /// The node stopped where it was asked to (`--stop-after`).
    Stopped(Stop),
    /// The source does not migrate to the destination (PAS-0003 §3.1):
    /// nothing of the migration is journaled, requested or sealed.
    NotAdmitted(pas_migration::destination::Refused),
    /// A tool answered with an error, whose text is data: the intent stays
    /// open, and a restart reconciles it by its class.
    Tool(String),
    /// Anything else: storage, the connection, an unexpected answer.
    Other(String),
}

impl Failure {
    /// The exit status of `pas-node` for this failure.
    pub const fn code(&self) -> u8 {
        match self {
            Failure::Other(_) | Failure::Tool(_) => 1,
            Failure::Refused(_) => 2,
            Failure::NeedsHuman(_) => 3,
            Failure::Authority(_) | Failure::Superseded => 4,
            Failure::Stopped(_) => 5,
            Failure::NotAdmitted(_) => 6,
        }
    }

    /// The outcome line's words for this failure: a kind and, for a
    /// refusal, the rule, as stable names a test can compare.
    pub fn outcome(&self) -> String {
        match self {
            Failure::Refused(error) => format!("refused {}", refusal(error)),
            Failure::NeedsHuman(_) => "needs-human".into(),
            Failure::Authority(refused) => format!("authority {}", authority_refusal(refused)),
            Failure::Superseded => "superseded".into(),
            Failure::Stopped(stop) => format!("stopped {}", stop.name()),
            Failure::NotAdmitted(refused) => format!("not-admitted {}", refused.name()),
            Failure::Tool(_) => "failed tool".into(),
            Failure::Other(_) => "failed".into(),
        }
    }
}

/// The stable name of the rule a package was refused under. The names are
/// written out, so that renaming an error changes none of them.
const fn refusal(error: &pas_migration::accept::Error) -> &'static str {
    use pas_migration::accept::Error as Accept;
    use pas_package::open::Error as Open;
    match error {
        Accept::NotHandedToMe => "not-handed-to-me",
        Accept::Replayed => "replayed",
        Accept::NotNewer { .. } => "not-newer",
        Accept::Package(error) => match error {
            Open::Envelope(_) => "envelope",
            Open::NotEncryptedForMe => "not-encrypted-for-me",
            Open::Decrypt => "decrypt",
            Open::Inner(_) => "inner",
            Open::ManifestEnvelope(_) => "manifest-envelope",
            Open::Manifest(_) => "manifest",
            Open::NotForMe => "not-for-me",
            Open::WrongAgent => "wrong-agent",
            Open::HeadMismatch => "head-mismatch",
            Open::Sections => "sections",
            Open::Section(_) => "section",
            Open::Journal(_) => "journal",
            Open::EmptyJournal => "empty-journal",
            Open::ManifestSignature => "manifest-signature",
            Open::Content(_) => "content",
            Open::State(_) => "state",
            Open::Checkpoint => "checkpoint",
            Open::Agreement(_) => "agreement",
            Open::Artefacts => "artefacts",
            Open::Extensions => "extensions",
        },
    }
}

/// The stable name of a refusal of the lease authority.
const fn authority_refusal(refused: &wire::Refused) -> &'static str {
    use wire::Refused;
    match refused {
        Refused::Request => "request",
        Refused::UnknownAgent => "unknown-agent",
        Refused::AlreadyRegistered => "already-registered",
        Refused::Full => "full",
        Refused::Signature => "signature",
        Refused::StaleEpoch { .. } => "stale-epoch",
        Refused::NotActive => "not-active",
        Refused::NotPending => "not-pending",
        Refused::WrongInstance => "wrong-instance",
        Refused::NoHandover => "no-handover",
        Refused::Replayed => "replayed",
        Refused::DeadlinePassed => "deadline-passed",
        Refused::NotExpired => "not-expired",
        Refused::Chain => "chain",
        Refused::WrongEntry => "wrong-entry",
        Refused::EpochExhausted => "epoch-exhausted",
        Refused::Certificate => "certificate",
        Refused::InvalidKey => "invalid-key",
        Refused::AccountTooLong => "account-too-long",
        Refused::Unknown(_) => "unknown",
        Refused::UnknownOutcome(_) => "unknown-outcome",
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failure::Refused(why) => write!(f, "package refused: {why:?}"),
            Failure::NeedsHuman(why) => write!(f, "needs a human: {why}"),
            Failure::Authority(refused) => write!(f, "lease authority refused: {refused:?}"),
            Failure::Superseded => f.write_str("the lease is held by another instance"),
            Failure::Stopped(stop) => write!(f, "stopped after {}, as asked", stop.name()),
            Failure::NotAdmitted(refused) => write!(f, "no migration: {refused}"),
            Failure::Tool(text) => write!(f, "a tool answered with an error: {text:?}"),
            Failure::Other(why) => f.write_str(why),
        }
    }
}

/// A point at which `pas-node` stops when `--stop-after` names it: a
/// boundary of PAS-0003 §3, or one inside a step that writes twice. The
/// node has written everything before the point and nothing after it, as a
/// process killed there would leave it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// Source, after step 2: the state is saved, nothing of the migration
    /// is journaled.
    Quiescence,
    /// Source, after steps 3 and 4: the checkpoint and the lease transfer
    /// are journaled; the authority has not seen them.
    Fence,
    /// Source, after step 5: the authority accepted the begin handover; no
    /// package is sealed.
    Handover,
    /// Destination, after step 7: the package's bytes are kept.
    Store,
    /// Destination, after steps 8 and 9: the package is verified and
    /// accepted by the rules of PAS-0003 §4; nothing is imported.
    Verify,
    /// Destination, after the import of step 10, before the activation.
    Import,
    /// Destination, after the activation of step 10, before the package is
    /// recorded as accepted.
    Activate,
    /// Destination, after step 11's entry is journaled, before the renewal
    /// that reports it.
    Accept,
    /// Destination, after step 12.
    Rebind,
    /// Destination, after step 13, before the plan goes on.
    Reconcile,
}

impl Stop {
    const ALL: [Stop; 10] = [
        Stop::Quiescence,
        Stop::Fence,
        Stop::Handover,
        Stop::Store,
        Stop::Verify,
        Stop::Import,
        Stop::Activate,
        Stop::Accept,
        Stop::Rebind,
        Stop::Reconcile,
    ];

    /// The point's name on the command line.
    pub const fn name(self) -> &'static str {
        match self {
            Stop::Quiescence => "quiescence",
            Stop::Fence => "fence",
            Stop::Handover => "handover",
            Stop::Store => "store",
            Stop::Verify => "verify",
            Stop::Import => "import",
            Stop::Activate => "activate",
            Stop::Accept => "accept",
            Stop::Rebind => "rebind",
            Stop::Reconcile => "reconcile",
        }
    }

    /// The point named `name`.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|stop| stop.name() == name)
    }
}

/// Stops if `stop` is `here`.
fn pause(stop: Option<Stop>, here: Stop) -> Result<(), Failure> {
    if stop == Some(here) {
        return Err(Failure::Stopped(here));
    }
    Ok(())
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
    /// Effect classes the deployment declares for tools, in place of the
    /// example's. Only a source that deploys the agent reads them; a
    /// destination takes every class from the package.
    pub classes: Vec<(String, EffectClass)>,
    /// The operator's list of allowed destinations (`--allow`). Only a
    /// source that migrates reads it; without one, no destination is
    /// allowed.
    pub allowed: Vec<Destination>,
    /// The signed statement the source holds for its destination
    /// (`--statement`), if any.
    pub statement: Option<Vec<u8>>,
}

impl Config {
    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }
}

/// The file a node keeps its state in, after the journal length it matches.
const SNAPSHOT: &str = "snapshot";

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
    /// The journal length the snapshot on disk was taken at.
    saved: Option<u64>,
    /// Where to stop, if anywhere.
    stop: Option<Stop>,
    /// What the model said when a destination asked it again before the
    /// plan went on, if it said anything.
    said: Option<String>,
}

impl<R: Read, W: Write> Node<R, W> {
    fn new(
        client: Client<R, W>,
        config: Config,
        journal: Journal<StoolapStore>,
        state: State,
        signer: SigningKey,
        stop: Option<Stop>,
    ) -> Self {
        Self {
            client,
            config,
            journal,
            state,
            signer,
            holder: None,
            scratch: vec![0u8; MAX_ENTRY_LEN],
            out: vec![0u8; MAX_ENTRY_LEN],
            saved: None,
            stop,
            said: None,
        }
    }

    fn agent(&self) -> AgentId {
        self.journal.position().journal
    }

    /// Every call leaves the process here, so the state is saved first: a
    /// process killed while it waits for an answer leaves a snapshot that
    /// matches its journal. Each change of the state goes with an entry and
    /// is made with no call between the two, so at a call the state and the
    /// journal agree.
    fn call(&mut self, call: &Call) -> Result<Reply, Failure> {
        self.snapshot()?;
        self.client.call(call).map_err(fail("testbed"))
    }

    /// Writes the state, and the journal length it matches, to the file
    /// `snapshot`, if the journal has grown since the last time.
    fn snapshot(&mut self) -> Result<(), Failure> {
        let seq = self.journal.position().seq;
        if self.saved == Some(seq) {
            return Ok(());
        }
        let mut bytes = seq.to_be_bytes().to_vec();
        bytes.extend_from_slice(&self.state.to_bytes());
        write_atomic(&self.config.path(SNAPSHOT), &bytes).map_err(fail("snapshot"))?;
        self.saved = Some(seq);
        Ok(())
    }

    /// Stops, with the snapshot written, if `here` is where it was asked to.
    fn pause(&mut self, here: Stop) -> Result<(), Failure> {
        if self.stop == Some(here) {
            self.snapshot()?;
        }
        pause(self.stop, here)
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
        if end < head.seq {
            // The authority has seen entries this journal does not hold: a
            // request from it would report nothing and act behind them.
            return Err(Failure::Other(format!(
                "the journal ends at {end}, before the authority's head {}",
                head.seq
            )));
        }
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
        let now = self.now()?;
        self.grant_holds(call, now)?;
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
            Reply::Failed(ErpFailure::Tool(text)) => Err(Failure::Tool(text)),
            Reply::Failed(failure) => Err(Failure::Other(format!("ERP: {failure:?}"))),
            reply => Err(Failure::Other(format!("ERP: {reply:?}"))),
        }
    }

    /// Whether the grant `call` names still holds: no credential is asked
    /// for, and no intent announced, under a grant that ended (PAS-0003 §5;
    /// PAS-0001 §5 rule 8). An effect that needs one waits for a person.
    /// A grant that expired since step 12 no longer holds either.
    fn grant_holds(&self, call: &ToolCall, now: Timestamp) -> Result<(), Failure> {
        let Some(id) = call.grant else {
            return Ok(());
        };
        let holds = self.state.capabilities.grants.iter().any(|grant| {
            grant.id == id
                && grant.revoked_at.is_none()
                && grant.expires_at.is_none_or(|end| now < end)
        });
        if holds {
            Ok(())
        } else {
            Err(Failure::NeedsHuman(format!(
                "grant {} ended; {} needs it",
                id.0, call.tool.0
            )))
        }
    }

    /// Whether `call` may be made under its tool's approval rule: if a
    /// constraint requires approval for the tool, a granted approval that
    /// nothing has used holds exactly this call (PAS-0001 §5 rule 11,
    /// PAS-0003 §6.1), has not lapsed, and every dependency it names holds
    /// in the state (§6.2). A call that differs from the approved one, as
    /// after its grant was narrowed, waits for a new approval: no intent is
    /// announced for it, and the approval is left unused.
    fn approved(
        &self,
        call: &ToolCall,
        step: StepId,
        key: &IdempotencyKey,
        now: Timestamp,
    ) -> Result<(), Failure> {
        let required = self.state.intent.constraints.iter().any(|constraint| {
            matches!(&constraint.rule, Rule::ApprovalRequired { tool, .. } if *tool == call.tool)
        });
        if !required {
            return Ok(());
        }
        // The reason given is that of the step's own approval, the first
        // of them; an approval of another step gives the reason only when
        // the step has none.
        let mut why = None;
        let mut elsewhere = None;
        for approval in &self.state.execution.approvals {
            match pas_migration::usable(&self.state, approval, call, step, key, now) {
                Ok(()) => return Ok(()),
                Err(reason) if approval.step == step => why = why.or(Some(reason)),
                Err(reason) => elsewhere = elsewhere.or(Some(reason)),
            }
        }
        let why = why.or(elsewhere);
        Err(Failure::NeedsHuman(match why {
            Some(reason) => format!("{reason}: {} is not made", call.tool.0),
            None => format!("no approval of this call of {}", call.tool.0),
        }))
    }

    /// The call a new step makes at `step`: the scenario's, and, where the
    /// approval of the step holds the SHA-256 of an outcome in its call
    /// (PAS-0003 §6.1), that member too. The outcome used is the recorded
    /// one. If the model was asked again in this process and said something,
    /// the member is the SHA-256 of what it said now, so that the call is
    /// the one this run would make and not the one that was approved.
    fn call_of(&self, step: StepId) -> Option<(IdempotencyKey, EffectClass, ToolCall)> {
        let (key, class, mut call) = scenario::new_call_at(&self.state, step)?;
        self.with_outcome(step, &mut call, self.said.as_deref());
        Some((key, class, call))
    }

    /// Adds to `call` the outcome member the approval of `step` holds, if
    /// it holds one: the SHA-256 of `said`, or with none the recorded one.
    fn with_outcome(&self, step: StepId, call: &mut ToolCall, said: Option<&str>) {
        let recorded = self
            .state
            .execution
            .approvals
            .iter()
            .filter(|approval| approval.step == step)
            .find_map(|approval| approval.call.args.get(scenario::OUTCOME))
            .cloned();
        if let (Some(recorded), Value::Map(args)) = (recorded, &mut call.args) {
            let outcome = said.map_or(recorded, |said| Value::text(&scenario::outcome(said)));
            args.insert(scenario::OUTCOME, outcome);
        }
    }

    /// Journals `value` as the result of `call` under `key`, unless it names
    /// another target than the call does (PAS-0003 §6.1, N-PRIV-06): then no
    /// success is recorded, the intent stays open, and a person decides.
    fn settle(
        &mut self,
        key: IdempotencyKey,
        call: &ToolCall,
        value: Value,
    ) -> Result<(), Failure> {
        if let Some(member) = scenario::target_member(&call.tool) {
            let asked = call.args.get(member);
            let answered = value.get(member);
            if answered.is_some() && answered != asked {
                self.snapshot()?;
                return Err(Failure::NeedsHuman(format!(
                    "the answer of {} names another {member} than its call",
                    call.tool.0
                )));
            }
        }
        self.result(key, value)
    }

    /// Step 12 of PAS-0003: each grant again, at the destination's time.
    ///
    /// - A grant that ended (expired, revoked, bound to a device) is
    ///   recorded as revoked by an entry of its own (PAS-0001 §5 rule 8);
    ///   the effects that need it stop when they come.
    /// - A carried grant is bounded by what the environment offers under its
    ///   capability. A wider offer gains nothing. A narrower one is the
    ///   issuer's authorisation to narrow (PAS-0003 §5): the carried grant
    ///   is recorded as revoked, and the narrowed one as a new grant whose
    ///   parent it is, before either is used.
    /// - Before that, a grant the destination would carry is compared with
    ///   the account of grants the authority kept for the handover
    ///   (PAS-0003 §5, N-PRIV-09). A grant the account does not list, lists
    ///   twice or lists as ended is recorded as revoked, and the issuer is
    ///   not asked about it. A grant the account lists as narrowed is kept
    ///   only as a narrower grant this node journals; with nothing narrower
    ///   offered, it is recorded as revoked.
    ///
    /// Every grant that ends here ends by an entry, so a node started again
    /// finds it ended in its state. It reads the account again all the same:
    /// the authority keeps it for as long as the epoch lasts, and the
    /// comparison of a grant that is already ended or narrowed changes
    /// nothing.
    fn rebind(&mut self) -> Result<(), Failure> {
        let account = self.account()?;
        let now = self.now()?;
        for (id, disposition) in pas_migration::rebind(&self.state.capabilities.grants, now) {
            let index = self
                .state
                .capabilities
                .grants
                .iter()
                .position(|grant| grant.id == id)
                .ok_or_else(|| Failure::Other("grant".into()))?;
            let grant = self.state.capabilities.grants[index].clone();
            if disposition != Disposition::Carried {
                if grant.revoked_at.is_none() {
                    self.end_grant(index, now)?;
                }
                continue;
            }
            // A grant this node narrowed before is listed under the grant
            // it was narrowed from, as narrowed.
            let listed = self.listed(&account, &grant);
            let mine = if listed == grant.id {
                Disposition::Carried
            } else {
                Disposition::Narrowed
            };
            let agreed = pas_migration::compare(&account, &[(listed, mine)])
                .first()
                .map_or(Disposition::Ended, |&(_, agreed)| agreed);
            if agreed == Disposition::Ended {
                self.end_grant(index, now)?;
                continue;
            }
            let offered = match self.call(&Call::Offer(grant.capability.clone()))? {
                Reply::Offered(None) => None,
                Reply::Offered(Some(bytes)) => {
                    Some(decode_strict::<Grant>(&bytes).map_err(fail("offer"))?)
                }
                reply => return Err(Failure::Other(format!("offer: {reply:?}"))),
            };
            let bound = pas_migration::bound(&grant, offered.as_ref());
            if bound.tools.is_empty() {
                // An offer that shares no tool with the grant leaves nothing
                // of it.
                self.end_grant(index, now)?;
            } else if bound != grant {
                self.narrow(index, bound, now)?;
            } else if agreed == Disposition::Narrowed && mine == Disposition::Carried {
                // The account says narrowed and not to what; the issuer
                // offers nothing narrower, so nothing of the grant is known
                // to be left.
                self.end_grant(index, now)?;
            }
        }
        Ok(())
    }

    /// The account of grants the authority keeps for the handover that began
    /// this epoch. With none kept, no grant is accounted for.
    fn account(&mut self) -> Result<Vec<(u32, Disposition)>, Failure> {
        let agent = self.agent();
        match self.call(&Call::Account(agent))? {
            Reply::Account(account) => Ok(account.unwrap_or_default()),
            reply => Err(Failure::Other(format!("account: {reply:?}"))),
        }
    }

    /// The identifier the account lists `grant` under: its own, or, for a
    /// grant narrowed after the handover, that of the nearest grant it was
    /// narrowed from that the account lists. A grant the account lists under
    /// no identifier keeps its own, and is not accounted for.
    fn listed(&self, account: &[(u32, Disposition)], grant: &Grant) -> GrantId {
        let lists = |id: GrantId| account.iter().any(|(listed, _)| *listed == id.0);
        let mut current = grant;
        loop {
            if lists(current.id) {
                return current.id;
            }
            let parent = current.parent.and_then(|parent| {
                self.state
                    .capabilities
                    .grants
                    .iter()
                    .find(|grant| grant.id == parent)
            });
            match parent {
                // Identifiers ascend from parent to child, so this ends.
                Some(parent) if parent.id.0 < current.id.0 => current = parent,
                _ => return grant.id,
            }
        }
    }

    /// Replaces the grant at `index` by `narrowed`: the grant is recorded as
    /// revoked, then `narrowed` as a new grant attenuated from it, each by
    /// an entry of its own (PAS-0001 §5 rules 7 and 8).
    fn narrow(&mut self, index: usize, mut narrowed: Grant, now: Timestamp) -> Result<(), Failure> {
        let parent = self.state.capabilities.grants[index].id;
        self.end_grant(index, now)?;
        let seq = self.journal.position().seq;
        let id = self
            .state
            .capabilities
            .grants
            .iter()
            .map(|grant| grant.id.0)
            .max()
            .unwrap_or(0)
            + 1;
        narrowed.id = GrantId(id);
        narrowed.parent = Some(parent);
        narrowed.granted_at = JournalSeq(seq);
        narrowed.revoked_at = None;
        let content = encode(&narrowed);
        let appended = self.append(now, Body::Grant(&content))?;
        if appended.seq != seq {
            return Err(Failure::Other("the grant's entry moved".into()));
        }
        // The grants stay in ascending order of identifier.
        self.state.capabilities.grants.push(narrowed);
        scenario::on_entry(&mut self.state, seq);
        Ok(())
    }

    /// Records the grant at `index` as revoked, by an entry at `now` that is
    /// the grant with its revocation (PAS-0001 §5 rule 8).
    fn end_grant(&mut self, index: usize, now: Timestamp) -> Result<(), Failure> {
        let seq = self.journal.position().seq;
        let mut ended = self.state.capabilities.grants[index].clone();
        ended.revoked_at = Some(JournalSeq(seq));
        let content = encode(&ended);
        let appended = self.append(now, Body::Grant(&content))?;
        if appended.seq != seq {
            return Err(Failure::Other("the grant's entry moved".into()));
        }
        self.state.capabilities.grants[index] = ended;
        scenario::on_entry(&mut self.state, seq);
        Ok(())
    }

    /// Asks the model at `step`, giving it the facts the agent holds true
    /// now: those recorded and not retired (PAS-0001 §4). What it says is
    /// journaled as the agent's message and decides nothing: the next step
    /// still comes from the typed fields of the state. Returns what it said,
    /// or `None` if it said nothing; nothing is journaled then.
    fn ask_model(&mut self, step: StepId) -> Result<Option<(u64, Said)>, Failure> {
        let facts = self
            .state
            .memory
            .facts
            .iter()
            .filter(|fact| fact.retired.is_none())
            .map(|fact| fact.id.0)
            .collect();
        match self.call(&Call::Model {
            step: step.0,
            facts,
        })? {
            Reply::Silent => Ok(None),
            Reply::Said(said) => {
                let message = scenario::model_message(
                    &said.text,
                    said.fact.as_deref(),
                    said.proposal.as_deref(),
                );
                let seq = self.say(&message)?;
                scenario::on_entry(&mut self.state, seq);
                Ok(Some((seq, said)))
            }
            reply => Err(Failure::Other(format!("model: {reply:?}"))),
        }
    }

    /// The model's assessment after the budget check at `step`. A model with
    /// nothing to say leaves the example's assessment and its fact; a fact
    /// the model infers is recorded with the model as its source, as data;
    /// a model that says something and infers nothing records no fact.
    fn assess(&mut self, step: StepId) -> Result<(), Failure> {
        let (message, mut fact) = scenario::assessment();
        let said = match self.ask_model(step)? {
            Some((seq, said)) => match said.fact {
                Some(content) => {
                    fact.content = content;
                    seq
                }
                None => return Ok(()),
            },
            None => {
                let said = self.say(&message)?;
                scenario::on_entry(&mut self.state, said);
                said
            }
        };
        // The fact is stamped into the state first, so that the signed
        // content is the fact the state records. The time is read before:
        // between the change of the state and its entry there is no call.
        let at = self.now()?;
        let recorded = self.journal.position().seq;
        scenario::on_assessment(&mut self.state, said, recorded, fact);
        let stamped: &Fact = self
            .state
            .memory
            .facts
            .last()
            .ok_or_else(|| Failure::Other("fact".into()))?;
        let content = encode(stamped);
        self.append(at, Body::MemoryFact(&content))?;
        Ok(())
    }

    /// Makes the call of `step` and journals its result.
    fn make_call(
        &mut self,
        step: StepId,
        stop: Option<MigrateAt>,
    ) -> Result<Option<Ended>, Failure> {
        let (key, class, call) = self
            .call_of(step)
            .ok_or_else(|| Failure::Other(format!("no call for step {}", step.0)))?;
        let now = self.now()?;
        self.grant_holds(&call, now)?;
        self.approved(&call, step, &key, now)?;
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
                self.settle(key, &call, value)?;
                if budget {
                    self.assess(step)?;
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
                        // The refusal is journaled, so that a node started
                        // again finds it and does not ask again.
                        Reply::Decision(Decision::Denied(approver)) => {
                            let seq = self.say(&scenario::approval_denial(&approver))?;
                            scenario::on_approval_denied(&mut self.state, seq, pending.0);
                            self.snapshot()?;
                            return Err(Failure::NeedsHuman(format!("denied by {approver}")));
                        }
                        reply => return Err(Failure::Other(format!("approval: {reply:?}"))),
                    }
                }
                Next::Reconcile { key, decision } => self.reconcile_one(key, decision)?,
                // What the model says is kept; what the step decides is
                // not in a typed field, so a person decides it.
                Next::Decide { step } => {
                    self.ask_model(step)?;
                    self.snapshot()?;
                    return Err(Failure::NeedsHuman(format!(
                        "step {} is for the model to decide, and nothing typed records it",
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
            .and_then(|step| {
                let (_, _, mut call) = scenario::call_at(&self.state, step)?;
                // An intent already made keeps its call: the outcome in it
                // is the recorded one.
                self.with_outcome(step, &mut call, None);
                Some(call)
            })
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
                    self.settle(key, &call, value)?;
                    false
                }
                Reply::Found(None) if if_absent == Absent::Resend => true,
                Reply::Found(None) => {
                    return Err(Failure::NeedsHuman(format!("effect {key:?} not found")));
                }
                // The intent stays open and keeps its status: another lookup
                // may answer it. Nothing else is done before (PAS-0003 §6).
                Reply::Failed(failure) => {
                    return Err(Failure::NeedsHuman(format!(
                        "the lookup of effect {key:?} failed: {failure:?}"
                    )));
                }
                reply => return Err(Failure::Other(format!("lookup: {reply:?}"))),
            },
        };
        if resend {
            match self.erp(key, effect.class, &call)? {
                Answer::Value(value) => self.settle(key, &call, value)?,
                Answer::Lost => return Err(Failure::Other("an ERP answer was lost".into())),
            }
            // A budget read made again is assessed as the first would have
            // been.
            if let (Some(step), "erp.budget.read") = (effect.step, call.tool.0.as_str()) {
                self.assess(step)?;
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

    /// The sequence number of the journal's last checkpoint entry: for a
    /// fenced source, the one its lease transfer follows.
    fn last_checkpoint(&self) -> Result<u64, Failure> {
        let mut position = genesis(self.config.authority);
        let mut last = None;
        for bytes in self.entries()? {
            let sealed = position.accept(&bytes).map_err(fail("journal"))?;
            if matches!(sealed.entry.body, Body::Checkpoint { .. }) {
                last = Some(sealed.entry.header.seq);
            }
        }
        last.ok_or_else(|| Failure::Other("a fenced journal without a checkpoint".into()))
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
        // Step 1 (PAS-0003 §3.1), before anything of the migration is
        // written: a refusal leaves the agent as it was, with its state
        // saved, so that the source can be started again.
        if let Err(refused) = pas_migration::admit(
            &self.config.allowed,
            destination,
            self.config.statement.as_deref(),
            &self.state,
        ) {
            self.snapshot()?;
            return Err(Failure::NotAdmitted(refused));
        }
        let state = self.state.to_bytes();
        self.save_state()?;
        self.pause(Stop::Quiescence)?;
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
        self.pause(Stop::Fence)?;
        self.hand_over(destination, package, suspended.checkpoint)
    }

    /// Steps 5 and 6, for a journal that ends with the lease transfer to
    /// `destination` after the checkpoint at `checkpoint`.
    fn hand_over(
        &mut self,
        destination: &Destination,
        package: &Path,
        checkpoint: u64,
    ) -> Result<u64, Failure> {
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
        match self.lease(holder.epoch(), at, operation)? {
            (Outcome::HandoverBegun { .. }, _) => {}
            (outcome, _) => return Err(Failure::Other(format!("handover: {outcome:?}"))),
        }
        self.pause(Stop::Handover)?;
        self.seal(destination, package, checkpoint)
    }

    /// Step 6: seals the journal, which ends with the lease transfer, and
    /// the state the checkpoint at `checkpoint` names, for `destination`,
    /// and writes the package to `package`. Returns the epoch the transfer
    /// moved to.
    fn seal(
        &mut self,
        destination: &Destination,
        package: &Path,
        checkpoint: u64,
    ) -> Result<u64, Failure> {
        let state = self.state.to_bytes();
        let at = self.now()?;
        let journal = self.entries()?;
        let journal: Vec<&[u8]> = journal.iter().map(Vec::as_slice).collect();
        let artefacts = [(sha256(PDF), PDF)];
        let contents = Contents {
            genesis: genesis(self.config.authority),
            state: &state,
            checkpoint,
            journal: &journal,
            artefacts: &artefacts,
            extensions: &[],
            created_at: at.0,
        };
        let sealed = pas_package::seal(&contents, &self.signer, destination, &mut OsRng)
            .map_err(fail("seal"))?;
        write_atomic(package, &sealed).map_err(fail("package file"))?;
        Ok(self.journal.position().epoch)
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

/// How a command of `pas-node` ended without failing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finish {
    /// The package is written; the source is fenced.
    Migrated,
    /// The handover was aborted, and the source finished the plan itself.
    AbortedAndFinished,
    /// The plan ran to its end.
    Finished,
}

impl Finish {
    /// The outcome line's words.
    pub const fn outcome(self) -> &'static str {
        match self {
            Finish::Migrated => "done migrated",
            Finish::AbortedAndFinished => "done aborted",
            Finish::Finished => "done finished",
        }
    }
}

/// What the source is to do with the agent: migrate at a point to a
/// destination, and perhaps abort the handover; or, with no point, run the
/// plan to its end.
#[derive(Debug, Clone, Copy)]
pub struct Plan {
    /// The migration point and the destination, if the agent migrates.
    pub migrate: Option<(MigrateAt, Destination)>,
    /// Whether to abort the handover once the package is written.
    pub abort: bool,
}

/// The source: deploys the agent in an empty directory and runs the plan.
/// With a migration point, it migrates the agent there through the package
/// file `package`; with `abort`, it then aborts the handover and finishes
/// the plan itself.
pub fn run<R: Read, W: Write>(
    client: Client<R, W>,
    config: Config,
    plan: Plan,
    package: &Path,
    stop: Option<Stop>,
) -> Result<Finish, Failure> {
    fs::create_dir_all(&config.dir).map_err(fail("directory"))?;
    let store = open_store(&config.path("journal"))?;
    let journal = Journal::create(store, genesis(config.authority)).map_err(fail("journal"))?;
    let mut state = scenario::deployment_state();
    for (tool, class) in &config.classes {
        let declared = state
            .capabilities
            .tools
            .iter_mut()
            .find(|declared| declared.id.0 == *tool)
            .ok_or_else(|| Failure::Other(format!("no tool {tool} to declare")))?;
        declared.effect = *class;
    }
    let mut node = Node::new(client, config, journal, state, source(), stop);
    node.deploy()?;
    node.activate()?;
    node.go_on(plan, package)
}

impl<R: Read, W: Write> Node<R, W> {
    /// Whether the source's plan stands at the migration point `at`.
    fn at_point(&self, at: MigrateAt) -> bool {
        match (at, next_action(&self.state)) {
            (MigrateAt::BeforeApproval, Next::RequestApproval { .. })
            | (MigrateAt::AwaitingApproval, Next::Wait { .. }) => true,
            (MigrateAt::DuringSubmission, _) => self
                .journal
                .open_intents()
                .as_slice()
                .iter()
                .any(|intent| intent.key == enterprise_procurement::SUBMIT_KEY),
            _ => false,
        }
    }

    /// The source, holding the lease and not fenced, carries out `plan`.
    fn go_on(&mut self, plan: Plan, package: &Path) -> Result<Finish, Failure> {
        let Some((at, destination)) = plan.migrate else {
            self.resume(false)?;
            return Ok(Finish::Finished);
        };
        if !self.at_point(at) {
            match self.drive(Some(at))? {
                Ended::MigrationPoint => {}
                Ended::Finished => {
                    return Err(Failure::Other(
                        "the plan finished before the migration point".into(),
                    ));
                }
            }
        }
        self.check()?;
        let epoch = self.migrate(&destination, package)?;
        self.after_sealing(epoch, plan.abort)
    }

    /// After the package is written: done, or with `abort`, the handover
    /// is aborted and the source finishes the plan.
    fn after_sealing(&mut self, epoch: u64, abort: bool) -> Result<Finish, Failure> {
        if !abort {
            return Ok(Finish::Migrated);
        }
        self.abort(epoch)?;
        self.resume(false)?;
        Ok(Finish::AbortedAndFinished)
    }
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
    /// to its end and checks and saves the final state. A destination
    /// (`arrived`) asks the model before the plan goes on, at the step it
    /// stands at, once each time it starts; what the model says decides
    /// nothing (PAS-0003 §6).
    fn resume(&mut self, arrived: bool) -> Result<(), Failure> {
        let open = pas_migration::reconcile(&self.state, self.journal.open_intents())
            .map_err(fail("reconcile"))?;
        for intent in open {
            self.reconcile_one(intent.key, intent.decision)?;
        }
        self.pause(Stop::Reconcile)?;
        if arrived {
            let step = self.state.execution.cursor.unwrap_or(StepId(0));
            self.said = self.ask_model(step)?.map(|(_, said)| said.text);
        }
        match self.drive(None)? {
            Ended::Finished => {}
            Ended::MigrationPoint => unreachable!("no migration point without a stop"),
        }
        self.check()?;
        self.snapshot()?;
        self.save_state()
    }
}

/// The lease authority's record of the agent, read before a node exists.
fn record_of<R: Read, W: Write>(
    client: &mut Client<R, W>,
    config: &Config,
) -> Result<Record, Failure> {
    let agent = genesis(config.authority).journal;
    match client
        .call(&Call::Inspect(agent))
        .map_err(fail("testbed"))?
    {
        Reply::Record(Some(record)) => Ok(record),
        reply => Err(Failure::Other(format!("lease record: {reply:?}"))),
    }
}

/// The destination: steps 7 to 14 of PAS-0003 for the package file
/// `package`, then the plan to its end.
pub fn receive<R: Read, W: Write>(
    client: Client<R, W>,
    config: Config,
    keys: &Keys,
    package: &Path,
    stop: Option<Stop>,
) -> Result<Finish, Failure> {
    // Step 7: the bytes are kept before anything is done with them.
    fs::create_dir_all(&config.dir).map_err(fail("directory"))?;
    let bytes = fs::read(package).map_err(fail("package file"))?;
    let kept = config.path("package");
    if package != kept.as_path() {
        write_atomic(&kept, &bytes).map_err(fail("package copy"))?;
    }
    pause(stop, Stop::Store)?;

    let mut client = client;
    let record = record_of(&mut client, &config)?;

    // Steps 8 and 9.
    let accepted_path = config.path("accepted");
    let accepted = Accepted::load(&accepted_path).map_err(fail("accepted record"))?;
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
    .map_err(Failure::Refused)?;
    pause(stop, Stop::Verify)?;

    // Step 10.
    let journal = import(&config, &verified)?;
    let mut node = Node::new(
        client,
        config,
        journal,
        verified.state,
        keys.signer.clone(),
        stop,
    );
    node.pause(Stop::Import)?;
    node.activate()?;
    node.pause(Stop::Activate)?;
    node.accepted(verified.manifest.package_id, verified.manifest.head)
}

/// The import of step 10. An import that stopped half way leaves a store
/// that is not empty; it is started again from the package kept in step 7.
fn import(config: &Config, verified: &Verified) -> Result<Journal<StoolapStore>, Failure> {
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
    match imported {
        Ok(journal) => Ok(journal),
        Err(pas_journal::journal::Error::NotEmpty) => {
            fs::remove_dir_all(&path).map_err(fail("journal directory"))?;
            pas_migration::import(
                open_store(&path)?,
                genesis(config.authority),
                &verified.journal,
                &head,
                &mut buffer,
            )
            .map_err(fail("import"))
        }
        Err(error) => Err(fail("import")(error)),
    }
}

impl<R: Read, W: Write> Node<R, W> {
    /// Steps 11 to 14 at a destination that holds the lease from the
    /// package `package` with head `head`. Each step that is already done,
    /// as a restart finds it, is not done again.
    fn accepted(&mut self, package: [u8; 16], head: Position) -> Result<Finish, Failure> {
        // Step 11: the package is recorded as accepted, the acceptance is
        // journaled and reported with the next renewal.
        let path = self.config.path("accepted");
        let mut accepted = Accepted::load(&path).map_err(fail("accepted record"))?;
        if !accepted.packages.contains(&package) {
            accepted
                .record(&path, package, head.epoch)
                .map_err(fail("accepted record"))?;
        }
        if self.journal.position().seq == head.seq {
            let seq = self.say(&scenario::acceptance(&package))?;
            scenario::on_entry(&mut self.state, seq);
        }
        self.pause(Stop::Accept)?;
        self.renew()?;

        // Step 12.
        self.rebind()?;
        self.pause(Stop::Rebind)?;

        // Steps 13 and 14.
        self.resume(true)?;
        Ok(Finish::Finished)
    }
}

/// A node started again in its directory after it stopped or was killed.
/// It reads the lease authority's record and goes on by the row of
/// PAS-0003 §7 that the record matches:
///
/// - it holds the lease: it opens its journal and its snapshot and goes on;
///   a destination with steps 11 to 14, a fenced source with step 5, any
///   other source with `plan`;
/// - its key is the writer of a pending epoch: it is a destination that has
///   not activated, and starts again from the package it kept at step 7;
/// - it handed the lease over and no instance took it up: it seals and
///   delivers again, or with `abort` aborts;
/// - otherwise the lease is another's, and it stops ([`Failure::Superseded`]).
///
/// `keys` are a destination's; without them the node is the source.
pub fn restart<R: Read, W: Write>(
    client: Client<R, W>,
    config: Config,
    keys: Option<&Keys>,
    plan: Plan,
    package: &Path,
    stop: Option<Stop>,
) -> Result<Finish, Failure> {
    let mut client = client;
    let record = record_of(&mut client, &config)?;
    let signer = keys.map_or_else(source, |keys| keys.signer.clone());
    let me = Signer::public_key(&signer);
    let kept = config.path("package");
    match record.state {
        Lease::Active {
            instance, expires, ..
        } if record.writer == me && instance == config.instance => {
            let (journal, state) = reopen(&config, keys, &record)?;
            let mut node = Node::new(client, config, journal, state, signer, stop);
            node.check()?;
            // The term of the lease is not kept; what is left of it now is
            // the window, which is never longer than the term.
            let now = node.now()?;
            let left = expires.0.saturating_sub(now.0);
            node.holder = Some(Holder::activated(
                record.journal(),
                record.epoch,
                instance,
                left,
                left / 10,
                now,
            ));
            if let Some(keys) = keys {
                let verified = open_kept(&kept, keys, &node.config)?;
                return node.accepted(verified.manifest.package_id, verified.manifest.head);
            }
            if node.journal.position().writer == me {
                return node.go_on(plan, package);
            }
            // Fenced: the journal ends with the lease transfer, and the
            // authority has not seen it.
            let (_, destination) = plan
                .migrate
                .ok_or_else(|| Failure::Other("a fenced source needs its destination".into()))?;
            let checkpoint = node.last_checkpoint()?;
            let epoch = node.hand_over(&destination, package, checkpoint)?;
            node.after_sealing(epoch, plan.abort)
        }
        Lease::Pending { .. } if record.writer == me => {
            let keys =
                keys.ok_or_else(|| Failure::Other("a pending writer without keys".into()))?;
            receive(client, config, keys, &kept, stop)
        }
        Lease::Pending {
            source: Some(source),
            deadline,
        } if source.writer == me && source.instance == config.instance && keys.is_none() => {
            let (journal, state) = reopen(&config, None, &record)?;
            let mut node = Node::new(client, config, journal, state, signer, stop);
            node.check()?;
            let now = node.now()?;
            // The source holds nothing now; an abort gives it a lease of the
            // same term as the handover's window, as far as it can tell.
            node.holder = Some(Holder::activated(
                record.journal(),
                record.epoch.saturating_sub(1),
                source.instance,
                deadline.0.saturating_sub(now.0),
                deadline.0.saturating_sub(now.0) / 10,
                now,
            ));
            if plan.abort {
                return node.after_sealing(record.epoch, true);
            }
            let (_, destination) = plan.migrate.ok_or_else(|| {
                Failure::Other("a source in handover needs its destination".into())
            })?;
            let checkpoint = node.last_checkpoint()?;
            node.seal(&destination, package, checkpoint)?;
            Ok(Finish::Migrated)
        }
        _ => Err(Failure::Superseded),
    }
}

/// The package a destination kept at step 7, opened without a known head:
/// it has been verified against one before.
fn open_kept(kept: &Path, keys: &Keys, config: &Config) -> Result<Verified, Failure> {
    let bytes = fs::read(kept).map_err(fail("kept package"))?;
    pas_package::open(
        &bytes,
        &keys.secret,
        &Expect {
            genesis: genesis(config.authority),
            me: keys.destination,
            known: None,
        },
    )
    .map_err(|error| Failure::Refused(pas_migration::accept::Error::Package(error)))
}

/// A holder's journal, verified up to the authority's head, and its
/// snapshot, which must match the journal's length.
///
/// A destination whose store holds no journal imports it again from the
/// package it kept, but only while the authority's head is still the
/// package's (PAS-0003 §7): once the authority has seen entries after it,
/// the package cannot give them back. Any other store that does not reach
/// the authority's head is left as it is, and the node goes no further.
fn reopen(
    config: &Config,
    keys: Option<&Keys>,
    record: &Record,
) -> Result<(Journal<StoolapStore>, State), Failure> {
    let known = record.head.with_authority(config.authority);
    let store = open_store(&config.path("journal"))?;
    let empty = store.len().map_err(fail("journal store"))? == 0;
    if let (true, Some(keys)) = (empty, keys) {
        let verified = open_kept(&config.path("package"), keys, config)?;
        if verified.manifest.head != known {
            return Err(Failure::Other(
                "the journal is gone, and the authority has seen entries after the package".into(),
            ));
        }
        drop(store);
        let journal = import(config, &verified)?;
        return Ok((journal, verified.state));
    }
    let mut buffer = vec![0u8; MAX_ENTRY_LEN];
    let journal = Journal::open(store, genesis(config.authority), Some(&known), &mut buffer)
        .map_err(fail("journal"))?;
    let bytes = fs::read(config.path(SNAPSHOT)).map_err(fail("snapshot"))?;
    let (seq, state) = bytes
        .split_first_chunk::<8>()
        .ok_or_else(|| Failure::Other("snapshot".into()))?;
    if u64::from_be_bytes(*seq) != journal.position().seq {
        return Err(Failure::Other(
            "the snapshot does not match the journal".into(),
        ));
    }
    let state = State::from_bytes(state).map_err(fail("snapshot"))?;
    Ok((journal, state))
}
