//! The test world every migration case shares: the testbed served to node
//! processes over their standard input and output, the directories of one
//! test, and what a completed migration leaves behind.
//!
//! The testbed runs in the test process. Its clock reads the times of the
//! example's observations when the ERP is read, and moves on by a
//! millisecond after each lease request: the authority refuses a request
//! that is not later than the holder's last one.

#![allow(dead_code)]

use std::fs;
use std::io::{BufReader, BufWriter, Read};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use enterprise_procurement::{Point, SUBMIT_KEY, state, submit_call};
use pas_conformance_testbed::wire::{self, Call, Denied, Failure as ErpFailure, Reply};
use pas_conformance_testbed::{Approver, Authority, Clock, Erp, Testbed};
use pas_journal::chain::{MAX_ENTRY_LEN, Position};
use pas_journal::entry::Body;
use pas_journal::envelope::{self, Signer};
use pas_journal::journal::Journal;
use pas_journal::store::{Index, Store};
use pas_lease::authority::{Outcome, Record, State as Lease};
use pas_lease::gateway::{CredentialRequest, GatewayId};
use pas_lease::request::{Entries, Operation, Request};
use pas_model::codec::encode;
use pas_model::effect::Part;
use pas_model::{AgentId, Digest, State, Timestamp, Value, decode_strict};
use pas_package::format::{self, SectionEntry};
use pas_package::records::{Decoded, decode, records};
use pas_package::{Destination, Expect, Manifest, SectionKind, Verified};
use pas_runtime_reference::keys::{Keys, OsRng, genesis, random16, sha256, source};
use pas_storage_stoolap::StoolapStore;

pub const GATEWAY: GatewayId = [0x6a; 16];
pub const SOURCE_INSTANCE: [u8; 16] = [0x51; 16];
pub const DESTINATION_INSTANCE: [u8; 16] = [0x52; 16];
pub const DESTINATION_SEED: [u8; 32] = [0x44; 32];
pub const TERM: u64 = 600_000;
pub const HANDOVER: u64 = 600_000;
const APPROVER: &str = "user:finance-approver@example.org";

/// When the example read the requisition, and when it read the budget.
pub const READ_AT: u64 = 1_796_385_500_000;
const BUDGET_AT: u64 = 1_796_385_600_000;

/// The tools of the example that write.
pub const SUBMIT: &str = "erp.requisition.submit";
pub const AUDIT: &str = "erp.audit.append";

/// The exit statuses of `pas-node`.
pub const DONE: i32 = 0;
pub const FAILED: i32 = 1;
pub const REFUSED: i32 = 2;
pub const NEEDS_HUMAN: i32 = 3;
pub const AUTHORITY: i32 = 4;
pub const STOPPED: i32 = 5;
pub const NOT_ADMITTED: i32 = 6;
/// The status this harness gives a node it killed.
pub const KILLED: i32 = -1;

pub fn authority_key() -> SigningKey {
    SigningKey::from_bytes(&[0x09; 32])
}

pub fn authority() -> [u8; 32] {
    Signer::public_key(&authority_key())
}

pub fn principal() -> SigningKey {
    SigningKey::from_bytes(&[0x0c; 32])
}

pub fn destination() -> Keys {
    Keys::from_seed(&DESTINATION_SEED)
}

/// The files of a world that hold the operator's list of allowed
/// destinations and the destination's statement.
pub const ALLOW: &str = "allow";
pub const STATEMENT: &str = "statement";

/// The digest of the policy the agent runs under.
pub fn policy() -> Digest {
    state(Point::BeforeApproval).trust.policy.digest
}

pub fn agent() -> AgentId {
    genesis(authority()).journal
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The program under test.
fn program() -> PathBuf {
    std::env::var_os("PAS_NODE").map_or_else(
        || PathBuf::from(env!("CARGO_BIN_EXE_migration-node")),
        PathBuf::from,
    )
}

/// The value the example observed for `subject`.
fn observed(subject: &str) -> Value {
    state(Point::BeforeApproval)
        .world
        .observations
        .into_iter()
        .find(|observation| observation.subject == subject)
        .map(|observation| observation.value)
        .unwrap()
}

/// The ERP of the example, where a submission gets the number `erp_number`.
pub fn erp(erp_number: &str) -> Erp {
    Erp::new()
        .read("erp.requisition.read", observed("erp:requisition/PR-1042"))
        .read(
            "erp.budget.read",
            observed("erp:cost-centre/CC-204/available"),
        )
        .write(
            SUBMIT,
            Value::map([("erp_number", Value::text(erp_number))]),
        )
        .write(AUDIT, Value::Null)
}

pub fn testbed() -> Testbed {
    let mut lease = Authority::new(authority_key(), TERM, HANDOVER);
    lease
        .register(
            genesis(authority()),
            Signer::public_key(&principal()),
            Timestamp(READ_AT + HANDOVER),
        )
        .unwrap();
    Testbed::new(
        lease,
        GATEWAY,
        erp("4500012345"),
        Approver::new(APPROVER),
        Clock::new(READ_AT - 60_000),
    )
}

/// How a node ended.
pub struct Exit {
    /// The exit status, or [`KILLED`].
    pub code: i32,
    pub stderr: String,
    /// The words of the node's last line, `outcome: …`; empty if it wrote
    /// none, as a killed node does not.
    pub outcome: String,
}

/// Called with the testbed after each call it answered, before the answer
/// goes back to the node.
pub type Hook<'a> = &'a mut dyn FnMut(&mut Testbed, &Call, &Reply);

/// Asked after each call the testbed answered: whether to kill the node
/// there, before it reads the answer.
pub type Kill<'a> = &'a mut dyn FnMut(&Call, &Reply) -> bool;

pub fn nothing(_: &mut Testbed, _: &Call, _: &Reply) {}

pub fn never(_: &Call, _: &Reply) -> bool {
    false
}

/// Whether `call` is an ERP call of `tool`.
pub fn is_erp_call(call: &Call, tool: &str) -> bool {
    match call {
        Call::Erp { call, .. } => {
            decode_strict::<pas_model::effect::ToolCall>(call).is_ok_and(|call| call.tool.0 == tool)
        }
        _ => false,
    }
}

/// Whether `call` asks the authority to begin a handover.
pub fn begins_handover(call: &Call) -> bool {
    let Call::Lease(bytes) = call else {
        return false;
    };
    let (request, _) = Request::parse(bytes).unwrap();
    matches!(request.operation, Operation::BeginHandover { .. })
}

/// Replaces a call of the node before the testbed answers it.
pub type Rewrite<'a> = &'a mut dyn FnMut(Call) -> Call;

/// Runs the node with `arguments`, serving it from `testbed` until it
/// exits or `kill` says to kill it. Each call passes through `rewrite`
/// first.
fn node(
    testbed: &Mutex<Testbed>,
    arguments: &[String],
    rewrite: Rewrite<'_>,
    hook: Hook<'_>,
    kill: Kill<'_>,
) -> Exit {
    let mut child = Command::new(program())
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let drain = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = stderr.read_to_string(&mut text);
        text
    });
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut writer = BufWriter::new(child.stdin.take().unwrap());
    let mut killed = false;
    while let Some(frame) = wire::read_frame(&mut reader).unwrap() {
        let call = rewrite(Call::decode(&frame).unwrap());
        let mut testbed = testbed.lock().unwrap();
        if let Call::Erp { call, .. } = &call {
            let call = decode_strict::<pas_model::effect::ToolCall>(call).unwrap();
            match call.tool.0.as_str() {
                "erp.requisition.read" => testbed.clock().set(READ_AT),
                "erp.budget.read" => testbed.clock().set(BUDGET_AT),
                _ => {}
            }
        }
        let reply = testbed.handle(&call);
        if matches!(call, Call::Lease(_)) {
            testbed.clock().advance(1);
        }
        hook(&mut testbed, &call, &reply);
        drop(testbed);
        if kill(&call, &reply) {
            // SIGKILL on Unix: the node gets no chance to write anything.
            child.kill().unwrap();
            killed = true;
            break;
        }
        if wire::write_frame(&mut writer, &reply.encode()).is_err() {
            break;
        }
    }
    drop(writer);
    let status = child.wait().unwrap();
    let code = if killed {
        KILLED
    } else {
        status.code().unwrap_or(KILLED)
    };
    let stderr = drain.join().unwrap();
    eprint!("{stderr}");
    let outcome = stderr
        .lines()
        .rev()
        .find_map(|line| line.strip_prefix("outcome: "))
        .unwrap_or_default()
        .to_string();
    Exit {
        code,
        stderr,
        outcome,
    }
}

/// One test's testbed and directories.
pub struct World {
    pub root: PathBuf,
    pub testbed: Mutex<Testbed>,
}

impl World {
    pub fn new(name: &str) -> Self {
        Self::with(name, testbed())
    }

    /// A world around `testbed`.
    pub fn with(name: &str, testbed: Testbed) -> Self {
        let root = std::env::temp_dir().join(format!(
            "pas-conformance-migration-{name}-{}-{}",
            std::process::id(),
            hex(&random16()[..4])
        ));
        fs::create_dir_all(&root).unwrap();
        Self {
            root,
            testbed: Mutex::new(testbed),
        }
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    fn common(&self, dir: &str, package: &str, instance: &[u8; 16]) -> Vec<String> {
        [
            "--dir".into(),
            self.path(dir).display().to_string(),
            "--package".into(),
            self.path(package).display().to_string(),
            "--authority".into(),
            hex(&authority()),
            "--gateway".into(),
            hex(&GATEWAY),
            "--instance".into(),
            hex(instance),
        ]
        .into()
    }

    /// The source's arguments after its command: migrate at `point` to the
    /// destination through the file `package`, or with no point, run the
    /// plan to its end.
    pub fn source_arguments(&self, point: Option<Point>) -> Vec<String> {
        let mut arguments = self.common("source", "package", &SOURCE_INSTANCE);
        match point {
            None => arguments.extend(["--migrate-at".into(), "none".into()]),
            Some(point) => {
                let to = destination().destination;
                // What PAS-0003 §3.1 asks for: the operator's list and the
                // destination's statement. A test that wrote its own keeps
                // them.
                if !self.path(ALLOW).exists() {
                    self.allow(&[to]);
                }
                if !self.path(STATEMENT).exists() {
                    self.state_policy(policy());
                }
                arguments.extend([
                    "--allow".into(),
                    self.path(ALLOW).display().to_string(),
                    "--statement".into(),
                    self.path(STATEMENT).display().to_string(),
                    "--migrate-at".into(),
                    point.name().into(),
                    "--to-sign".into(),
                    hex(&to.signing),
                    "--to-encrypt".into(),
                    hex(&to.encryption),
                ]);
            }
        }
        arguments
    }

    /// Writes the operator's list of allowed destinations.
    pub fn allow(&self, allowed: &[Destination]) {
        let lines: String = allowed
            .iter()
            .map(|to| format!("{} {}\n", hex(&to.signing), hex(&to.encryption)))
            .collect();
        fs::write(self.path(ALLOW), lines).unwrap();
    }

    /// Has the destination state, with `pas-node statement`, that it runs
    /// under the policy with the digest `policy`.
    pub fn state_policy(&self, policy: Digest) {
        let status = Command::new(program())
            .args([
                "statement",
                "--seed",
                &hex(&DESTINATION_SEED),
                "--policy",
                &hex(&policy.0),
                "--issued-at",
                &READ_AT.to_string(),
                "--out",
                &self.path(STATEMENT).display().to_string(),
            ])
            .status()
            .unwrap();
        assert!(status.success(), "pas-node statement");
    }

    /// The destination's arguments after its command, for the package file
    /// `package`.
    pub fn destination_arguments(&self, package: &str) -> Vec<String> {
        let mut arguments = self.common("destination", package, &DESTINATION_INSTANCE);
        arguments.extend(["--seed".into(), hex(&DESTINATION_SEED)]);
        arguments
    }

    /// Runs `pas-node command arguments…`, stopping at `stop` if it is
    /// given, and killing the node where `kill` says.
    pub fn launch(
        &self,
        command: &str,
        arguments: Vec<String>,
        stop: Option<&str>,
        hook: Hook<'_>,
        kill: Kill<'_>,
    ) -> Exit {
        let mut all = vec![command.to_string()];
        all.extend(arguments);
        if let Some(stop) = stop {
            all.extend(["--stop-after".into(), stop.into()]);
        }
        node(&self.testbed, &all, &mut |call| call, hook, kill)
    }

    /// The source, migrating at `point`, with `extra` arguments.
    pub fn run_with(&self, point: Point, extra: &[String], hook: Hook<'_>) -> Exit {
        self.run_rewriting(point, extra, &mut |call| call, hook)
    }

    /// [`World::run_with`], with each call of the source passed through
    /// `rewrite` before the testbed answers it.
    pub fn run_rewriting(
        &self,
        point: Point,
        extra: &[String],
        rewrite: Rewrite<'_>,
        hook: Hook<'_>,
    ) -> Exit {
        let mut all = vec!["run".to_string()];
        all.extend(self.source_arguments(Some(point)));
        all.extend(extra.iter().cloned());
        node(&self.testbed, &all, rewrite, hook, &mut never)
    }

    /// The source, migrating at `point` as an honest source would, but
    /// handing over `faulty`'s entries in place of `honest`'s: the entries
    /// its begin handover sends start at or before `checkpoint`, and are
    /// replaced by those of `faulty` from the same place on. The authority's
    /// head is then `faulty`'s.
    pub fn run_handing_over(
        &self,
        point: Point,
        honest: &[Vec<u8>],
        checkpoint: usize,
        faulty: &[Vec<u8>],
    ) -> Exit {
        let mut replaced = false;
        let exit = self.run_rewriting(
            point,
            &[],
            &mut |call| {
                let Call::Lease(bytes) = &call else {
                    return call;
                };
                let (request, _) = Request::parse(bytes).unwrap();
                let Operation::BeginHandover {
                    instance,
                    grants,
                    entries: sent,
                } = request.operation
                else {
                    return call;
                };
                // The entries since the last renewal, ending with the
                // checkpoint and the transfer: the same as the honest run's.
                let sent: Vec<&[u8]> = sent.iter().collect();
                let from = honest.len() - sent.len();
                assert!(from <= checkpoint);
                let expected: Vec<&[u8]> = honest[from..].iter().map(Vec::as_slice).collect();
                assert_eq!(sent, expected);
                let mine: Vec<&[u8]> = faulty[from..].iter().map(Vec::as_slice).collect();
                replaced = true;
                Call::Lease(lease_request(
                    &source(),
                    request.epoch,
                    request.at,
                    Operation::BeginHandover {
                        instance,
                        entries: Entries::List(&mine),
                        grants,
                    },
                ))
            },
            &mut nothing,
        );
        assert!(replaced, "no begin handover");
        exit
    }

    /// The entries of the journal in directory `dir`, decoded.
    pub fn decoded(&self, dir: &str) -> Vec<Decoded> {
        let mut position = genesis(authority());
        self.journal(dir, None)
            .iter()
            .map(|bytes| decode(&position.accept(bytes).unwrap()).unwrap())
            .collect()
    }

    /// The source: runs the plan to `point` and writes the package to the
    /// file `package`.
    pub fn run(&self, point: Point, abort: bool, hook: Hook<'_>) -> Exit {
        let mut arguments = self.source_arguments(Some(point));
        if abort {
            arguments.push("--abort".into());
        }
        self.launch("run", arguments, None, hook, &mut never)
    }

    /// The destination, given the package file `package`; with `stop`, it
    /// stops after the acceptance record.
    pub fn receive(&self, package: &str, stop: bool, hook: Hook<'_>) -> Exit {
        let arguments = self.destination_arguments(package);
        let stop = stop.then_some("accept");
        self.launch("receive", arguments, stop, hook, &mut never)
    }

    pub fn testbed(&self) -> MutexGuard<'_, Testbed> {
        self.testbed.lock().unwrap()
    }

    pub fn record(&self) -> Record {
        self.testbed().authority.inspect(&agent()).copied().unwrap()
    }

    /// The bytes of the package the source wrote.
    pub fn package(&self) -> Vec<u8> {
        fs::read(self.path("package")).unwrap()
    }

    /// The package, opened by the destination without a known head.
    pub fn opened(&self) -> Verified {
        let keys = destination();
        pas_package::open(
            &self.package(),
            &keys.secret,
            &Expect {
                genesis: genesis(authority()),
                me: keys.destination,
                known: None,
            },
        )
        .unwrap()
    }

    /// The entries of the journal in directory `dir`, verified from
    /// genesis and against `known`.
    pub fn journal(&self, dir: &str, known: Option<&Position>) -> Vec<Vec<u8>> {
        let store = StoolapStore::open(&self.path(dir).join("journal")).unwrap();
        let mut buffer = vec![0u8; MAX_ENTRY_LEN];
        let journal = Journal::open(store, genesis(authority()), known, &mut buffer).unwrap();
        (0..journal.position().seq)
            .map(|seq| {
                journal
                    .store()
                    .read(seq, &mut buffer)
                    .unwrap()
                    .unwrap()
                    .to_vec()
            })
            .collect()
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// A lease request signed by `signer`.
pub fn lease_request(
    signer: &SigningKey,
    epoch: u64,
    at: Timestamp,
    operation: Operation<'_>,
) -> Vec<u8> {
    let request = Request {
        journal: agent(),
        epoch,
        at,
        operation,
    };
    let mut scratch = vec![0u8; MAX_ENTRY_LEN * 4];
    let mut out = vec![0u8; MAX_ENTRY_LEN * 4];
    let length = request.seal(signer, &mut scratch, &mut out).unwrap();
    out.truncate(length);
    out
}

/// The source's submission, sent once more through the gateway under its
/// old lease.
pub fn submit_from_the_source(testbed: &mut Testbed) -> Reply {
    let request = CredentialRequest {
        journal: agent(),
        epoch: 1,
        instance: SOURCE_INSTANCE,
        key: SUBMIT_KEY,
        nonce: random16(),
        gateway: GATEWAY,
    };
    let mut credential = vec![0u8; 512];
    let length = request.seal(&source(), &mut credential).unwrap();
    credential.truncate(length);
    testbed.handle(&Call::Erp {
        credential,
        call: encode(&submit_call()),
    })
}

/// A journal held in memory, to sign entries after those of another.
#[derive(Default)]
pub struct VecStore(pub Vec<Vec<u8>>);

impl Store for VecStore {
    type Error = ();

    fn len(&self) -> Result<u64, ()> {
        Ok(self.0.len() as u64)
    }

    fn read<'b>(&self, seq: u64, buffer: &'b mut [u8]) -> Result<Option<&'b [u8]>, ()> {
        let Some(entry) = self.0.get(seq as usize) else {
            return Ok(None);
        };
        let target = buffer.get_mut(..entry.len()).ok_or(())?;
        target.copy_from_slice(entry);
        Ok(Some(target))
    }

    fn append(&mut self, seq: u64, bytes: &[u8], _: &Index) -> Result<(), ()> {
        if seq != self.0.len() as u64 {
            return Err(());
        }
        self.0.push(bytes.to_vec());
        Ok(())
    }
}

/// A package of `journal` and `state` as a faulty source would seal it:
/// laid out, signed and encrypted as PAS-0002 says, without the check
/// `pas_package::seal` makes of its own output. Its checkpoint is the last
/// one of `journal`.
pub fn faulty_package(verified: &Verified, journal: &[Vec<u8>], state: &State) -> Vec<u8> {
    let state = state.to_bytes();
    let list: Vec<&[u8]> = journal.iter().map(Vec::as_slice).collect();
    let artefacts: Vec<_> = verified
        .artefacts
        .iter()
        .map(|(digest, bytes)| (*digest, bytes.as_slice()))
        .collect();
    let sections = [
        (SectionKind::State, state),
        (SectionKind::Journal, format::encode_byte_list(&list)),
        (SectionKind::Artefacts, format::encode_artefacts(&artefacts)),
    ];
    let mut head = genesis(authority());
    let mut checkpoint = None;
    for bytes in journal {
        let sealed = head.accept(bytes).unwrap();
        if matches!(sealed.entry.body, Body::Checkpoint { .. }) {
            checkpoint = Some(sealed.entry.header.seq);
        }
    }
    let to = destination().destination;
    let manifest = Manifest {
        journal: agent(),
        genesis_writer: genesis(authority()).writer,
        genesis_epoch: genesis(authority()).epoch,
        head,
        destination: to,
        package_id: random16(),
        created_at: verified.manifest.created_at,
        checkpoint: checkpoint.unwrap(),
        sections: sections
            .iter()
            .map(|(kind, bytes)| SectionEntry {
                kind: *kind,
                length: bytes.len() as u64,
                digest: sha256(bytes),
            })
            .collect(),
    };
    let payload = format::encode_manifest(&manifest);
    let mut signed = vec![0u8; envelope::signed_len(payload.len()).unwrap()];
    let length =
        envelope::sign(&source(), format::CONTEXT_MANIFEST, &payload, &mut signed).unwrap();
    signed.truncate(length);
    let parts: Vec<&[u8]> = sections.iter().map(|(_, bytes)| bytes.as_slice()).collect();
    let inner = format::encode_inner(&signed, &parts);
    pas_package::seal::encrypt(&inner, &to.encryption, &mut OsRng).unwrap()
}

/// The ERP's count of requisitions and of audit records.
pub fn writes(world: &World) -> (usize, usize) {
    let testbed = world.testbed();
    (
        testbed.erp.writes_of("erp.requisition.submit"),
        testbed.erp.writes_of("erp.audit.append"),
    )
}

/// What every completed migration leaves behind; `package` is the
/// identifier of the package the destination took.
pub fn check_completed(world: &World, package: [u8; 16]) {
    let to = destination().destination;
    let record = world.record();
    {
        let mut testbed = world.testbed();
        let submissions = testbed.erp.writes_of("erp.requisition.submit");
        let audits = testbed.erp.writes_of("erp.audit.append");
        eprintln!(
            "ledger: {} effects, {submissions} requisition, {audits} audit record",
            testbed.erp.ledger().len()
        );
        assert_eq!(submissions, 1, "requisitions at the ERP");
        assert_eq!(audits, 1, "audit records at the ERP");

        // The approval came from the approver, once, and was granted.
        assert_eq!(testbed.approver.decided().len(), 1);
        assert!(testbed.approver.decided()[0].2);

        // One holder: the destination, in epoch 2.
        assert_eq!(record.epoch, 2);
        assert_eq!(record.writer, to.signing);
        assert!(
            matches!(record.state, Lease::Active { instance, .. } if instance == DESTINATION_INSTANCE)
        );

        // The source's lease is stale at the gateway, and nothing reaches
        // the ERP.
        let before = testbed.erp.ledger().len();
        assert_eq!(
            submit_from_the_source(&mut testbed),
            Reply::Failed(ErpFailure::Denied(Denied::Stale { current: 2 }))
        );
        assert_eq!(testbed.erp.ledger().len(), before);
    }

    // The destination's journal verifies from genesis up to the head the
    // authority knows, its first entry of epoch 2 names the package, and
    // its final state passes the integrity rules and agrees with it.
    let known = record.head.with_authority(authority());
    let entries = world.journal("destination", Some(&known));
    let mut position = genesis(authority());
    let mut decoded = Vec::new();
    let mut acceptance = None;
    for bytes in &entries {
        let sealed = position.accept(bytes).unwrap();
        if acceptance.is_none() && sealed.writer == to.signing {
            acceptance = Some(sealed.entry.body);
        }
        decoded.push(decode(&sealed).unwrap());
    }
    let Some(Body::Message(_)) = acceptance else {
        panic!("the destination's first entry is not a message: {acceptance:?}");
    };
    let named = decoded.iter().any(|entry| {
        matches!(entry, Decoded::Message(message)
            if message.parts.iter().any(|part| matches!(part, Part::Text(text)
                if text.contains(&hex(&package)))))
    });
    assert!(named, "no entry names the package");
    let finished =
        State::from_bytes(&fs::read(world.path("destination").join("state")).unwrap()).unwrap();
    finished.check().unwrap();
    finished.agrees_with(&records(&decoded)).unwrap();
    assert!(finished.execution.cursor.is_none());
}

/// The state the destination kept last: the one it saved at the end, or,
/// if it stopped before, the snapshot it wrote before its last call.
///
/// The snapshot is current only while every stop comes after a call: a stop
/// added straight after a state change, with no call in between, would read a
/// state one entry behind here.
pub fn final_state(world: &World) -> State {
    let dir = world.path("destination");
    if let Ok(bytes) = fs::read(dir.join("state")) {
        return State::from_bytes(&bytes).unwrap();
    }
    let snapshot = fs::read(dir.join("snapshot")).unwrap();
    State::from_bytes(&snapshot[8..]).unwrap()
}

/// Migrates at `point` after `prepare`, checks what a completed migration
/// leaves, and reports the package size and the time from the fence to the
/// destination's first call outside the authority.
pub fn migrate(name: &str, point: Point, prepare: impl FnOnce(&mut Testbed)) {
    let world = World::new(name);
    prepare(&mut world.testbed());
    let mut fenced = None;
    let exit = world.run(point, false, &mut |_, _, reply| {
        if let Reply::Accepted {
            outcome: Outcome::HandoverBegun { .. },
            ..
        } = reply
        {
            fenced = Some(Instant::now());
        }
    });
    assert_eq!(exit.code, DONE, "source");
    let package = world.opened().manifest.package_id;
    let size = world.package().len();

    // The approval is given only now: a destination that skipped a pending
    // approval would submit without one.
    world.testbed().approver.grant();
    let mut first = None;
    let exit = world.receive("package", false, &mut |_, call, _| {
        if first.is_none() && matches!(call, Call::Erp { .. } | Call::Approve { .. }) {
            first = Some(Instant::now());
        }
    });
    assert_eq!(exit.code, DONE, "destination");
    check_completed(&world, package);

    let elapsed = first.unwrap().duration_since(fenced.unwrap());
    eprintln!(
        "migration at {} ({name}): package {size} bytes, fence to first action {:.1} ms",
        point.name(),
        Duration::as_secs_f64(&elapsed) * 1000.0
    );
}
