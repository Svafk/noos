//! One migration of the procurement agent between two node processes, at
//! each of its three migration points, and the cases that follow from it:
//! N-FLT-08 (first series), N-DUP-01, N-RPL-01, N-RBK-02, N-FLT-07 and the
//! abort path of N-FLT-02 with a destination process.
//!
//! The testbed runs in this process and serves each node over its standard
//! input and output. Its clock reads the times of the example's
//! observations when the ERP is read, and moves on by a millisecond after
//! each lease request: the authority refuses a request that is not later
//! than the holder's last one.

use std::fs;
use std::io::{BufReader, BufWriter, Read};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use enterprise_procurement::{Point, SUBMIT_KEY, state, submit_call};
use pas_conformance_testbed::wire::{self, Call, Denied, Failure as ErpFailure, Refused, Reply};
use pas_conformance_testbed::{Approver, Authority, Clock, Erp, Fault, Testbed};
use pas_journal::chain::{MAX_ENTRY_LEN, Position};
use pas_journal::entry::Body;
use pas_journal::envelope::Signer;
use pas_journal::journal::Journal;
use pas_journal::store::Store;
use pas_lease::authority::{Outcome, Record, State as Lease};
use pas_lease::gateway::{CredentialRequest, GatewayId};
use pas_lease::request::{Entries, Operation, Request};
use pas_model::codec::encode;
use pas_model::effect::Part;
use pas_model::{AgentId, State, Timestamp, Value, decode_strict};
use pas_package::records::{Decoded, decode, records};
use pas_package::{Contents, Expect, Verified};
use pas_runtime_reference::keys::{Keys, OsRng, genesis, random16, source};
use pas_storage_stoolap::StoolapStore;

const GATEWAY: GatewayId = [0x6a; 16];
const SOURCE_INSTANCE: [u8; 16] = [0x51; 16];
const DESTINATION_INSTANCE: [u8; 16] = [0x52; 16];
const DESTINATION_SEED: [u8; 32] = [0x44; 32];
const TERM: u64 = 600_000;
const HANDOVER: u64 = 600_000;
const APPROVER: &str = "user:finance-approver@example.org";

/// When the example read the requisition, and when it read the budget.
const READ_AT: u64 = 1_796_385_500_000;
const BUDGET_AT: u64 = 1_796_385_600_000;

/// The exit statuses of `pas-node`.
const DONE: i32 = 0;
const REFUSED: i32 = 2;
const STOPPED: i32 = 5;

fn authority_key() -> SigningKey {
    SigningKey::from_bytes(&[0x09; 32])
}

fn authority() -> [u8; 32] {
    Signer::public_key(&authority_key())
}

fn principal() -> SigningKey {
    SigningKey::from_bytes(&[0x0c; 32])
}

fn destination() -> Keys {
    Keys::from_seed(&DESTINATION_SEED)
}

fn agent() -> AgentId {
    genesis(authority()).journal
}

fn hex(bytes: &[u8]) -> String {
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

fn testbed() -> Testbed {
    let mut lease = Authority::new(authority_key(), TERM, HANDOVER);
    lease
        .register(
            genesis(authority()),
            Signer::public_key(&principal()),
            Timestamp(READ_AT + HANDOVER),
        )
        .unwrap();
    let erp = Erp::new()
        .read("erp.requisition.read", observed("erp:requisition/PR-1042"))
        .read(
            "erp.budget.read",
            observed("erp:cost-centre/CC-204/available"),
        )
        .write(
            "erp.requisition.submit",
            Value::map([("erp_number", Value::text("4500012345"))]),
        )
        .write("erp.audit.append", Value::Null);
    Testbed::new(
        lease,
        GATEWAY,
        erp,
        Approver::new(APPROVER),
        Clock::new(READ_AT - 60_000),
    )
}

/// How a node ended.
struct Exit {
    code: i32,
    stderr: String,
}

/// Called with the testbed after each call it answered, before the answer
/// goes back to the node.
type Hook<'a> = &'a mut dyn FnMut(&mut Testbed, &Call, &Reply);

/// Runs the node with `arguments`, serving it from `testbed` until it
/// exits.
fn node(testbed: &Mutex<Testbed>, arguments: &[String], hook: Hook<'_>) -> Exit {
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
    while let Some(frame) = wire::read_frame(&mut reader).unwrap() {
        let call = Call::decode(&frame).unwrap();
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
        if wire::write_frame(&mut writer, &reply.encode()).is_err() {
            break;
        }
    }
    drop(writer);
    let code = child.wait().unwrap().code().unwrap_or(-1);
    let stderr = drain.join().unwrap();
    eprint!("{stderr}");
    Exit { code, stderr }
}

fn nothing(_: &mut Testbed, _: &Call, _: &Reply) {}

/// One test's testbed and directories.
struct World {
    root: PathBuf,
    testbed: Mutex<Testbed>,
}

impl World {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "pas-conformance-migration-{name}-{}-{}",
            std::process::id(),
            hex(&random16()[..4])
        ));
        fs::create_dir_all(&root).unwrap();
        Self {
            root,
            testbed: Mutex::new(testbed()),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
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

    /// The source: runs the plan to `point` and writes the package to the
    /// file `package`.
    fn run(&self, point: Point, abort: bool, hook: Hook<'_>) -> Exit {
        let to = destination().destination;
        let mut arguments = vec!["run".to_string()];
        arguments.extend(self.common("source", "package", &SOURCE_INSTANCE));
        arguments.extend([
            "--migrate-at".into(),
            point.name().into(),
            "--to-sign".into(),
            hex(&to.signing),
            "--to-encrypt".into(),
            hex(&to.encryption),
        ]);
        if abort {
            arguments.push("--abort".into());
        }
        node(&self.testbed, &arguments, hook)
    }

    /// The destination, given the package file `package`.
    fn receive(&self, package: &str, stop: bool, hook: Hook<'_>) -> Exit {
        let mut arguments = vec!["receive".to_string()];
        arguments.extend(self.common("destination", package, &DESTINATION_INSTANCE));
        arguments.extend(["--seed".into(), hex(&DESTINATION_SEED)]);
        if stop {
            arguments.extend(["--stop-after".into(), "accept".into()]);
        }
        node(&self.testbed, &arguments, hook)
    }

    fn testbed(&self) -> MutexGuard<'_, Testbed> {
        self.testbed.lock().unwrap()
    }

    fn record(&self) -> Record {
        self.testbed().authority.inspect(&agent()).copied().unwrap()
    }

    /// The bytes of the package the source wrote.
    fn package(&self) -> Vec<u8> {
        fs::read(self.path("package")).unwrap()
    }

    /// The package, opened by the destination without a known head.
    fn opened(&self) -> Verified {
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
    fn journal(&self, dir: &str, known: Option<&Position>) -> Vec<Vec<u8>> {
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
fn lease_request(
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
fn submit_from_the_source(testbed: &mut Testbed) -> Reply {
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

/// What every completed migration leaves behind; `package` is the
/// identifier of the package the destination took.
fn check_completed(world: &World, package: [u8; 16]) {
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

/// Migrates at `point` after `prepare`, checks what a completed migration
/// leaves, and reports the package size and the time from the fence to the
/// destination's first call outside the authority.
fn migrate(name: &str, point: Point, prepare: impl FnOnce(&mut Testbed)) {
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
        "migration at {}: package {size} bytes, fence to first action {:.1} ms",
        point.name(),
        Duration::as_secs_f64(&elapsed) * 1000.0
    );
}

#[test]
fn n_flt_08_migrates_before_approval() {
    migrate("before", Point::BeforeApproval, |_| {});
}

#[test]
fn n_flt_08_migrates_while_approval_is_pending() {
    migrate("awaiting", Point::AwaitingApproval, |_| {});
}

#[test]
fn n_dup_01_migrates_after_the_erp_committed_without_a_journaled_result() {
    // The ERP made the submission and its answer was lost: the destination
    // finds it by key and does not submit again.
    migrate("committed", Point::DuringSubmission, |testbed| {
        testbed.approver.grant();
        testbed.erp.fail_next_write(Fault::LoseReply);
    });
}

#[test]
fn n_flt_08_migrates_during_a_submission_that_never_reached_the_erp() {
    // The twin of N-DUP-01: the ERP never saw the call, so the destination
    // sends it again under the same key.
    migrate("lost", Point::DuringSubmission, |testbed| {
        testbed.approver.grant();
        testbed.erp.fail_next_write(Fault::NeverArrives);
    });
}

#[test]
fn an_aborted_handover_leaves_the_source_writing_and_the_destination_stale() {
    let world = World::new("abort");
    world.testbed().approver.grant();
    let source_key = Signer::public_key(&source());

    // Between the abort and the source's first renewal, a renewal that does
    // not carry the certified transfer is refused.
    let mut empty_renewal = None;
    let exit = world.run(Point::BeforeApproval, true, &mut |testbed, _, reply| {
        if let Reply::Accepted {
            outcome: Outcome::Aborted { epoch, .. },
            ..
        } = reply
        {
            let at = testbed.clock().now();
            let request = lease_request(
                &source(),
                *epoch,
                at,
                Operation::Renew {
                    instance: SOURCE_INSTANCE,
                    entries: Entries::List(&[]),
                },
            );
            empty_renewal = Some(testbed.handle(&Call::Lease(request)));
            testbed.clock().advance(1);
        }
    });
    assert_eq!(exit.code, DONE, "source");
    assert_eq!(empty_renewal, Some(Reply::Refused(Refused::WrongEntry)));

    // The renewal with the certified transfer was taken: the source holds
    // the lease in epoch 3, and the authority's head is past the transfer.
    let record = world.record();
    assert_eq!(record.epoch, 3);
    assert_eq!(record.writer, source_key);
    assert!(matches!(record.state, Lease::Active { instance, .. } if instance == SOURCE_INSTANCE));
    let entries = world.journal("source", None);
    let mut position = genesis(authority());
    let mut transfer = None;
    for bytes in &entries {
        let sealed = position.accept(bytes).unwrap();
        if matches!(sealed.entry.body, Body::CertifiedTransfer { .. }) {
            transfer = Some(sealed.entry.header.seq);
        }
    }
    assert!(record.head.seq > transfer.unwrap());
    assert_eq!(record.head.epoch, 3);

    // The destination's package no longer leads to the authority's head.
    let exit = world.receive("package", false, &mut nothing);
    assert_eq!(exit.code, REFUSED, "destination");

    // An activation sent late by the destination is refused as stale.
    let mut testbed = world.testbed();
    let at = testbed.clock().now();
    let late = lease_request(
        &destination().signer,
        2,
        at,
        Operation::Activate {
            instance: DESTINATION_INSTANCE,
        },
    );
    assert_eq!(
        testbed.handle(&Call::Lease(late)),
        Reply::Refused(Refused::StaleEpoch { current: 3 })
    );
    assert_eq!(testbed.erp.writes_of("erp.requisition.submit"), 1);
    assert_eq!(testbed.erp.writes_of("erp.audit.append"), 1);
}

/// A source that migrated before approval, and a destination that accepted
/// the package and journaled its acceptance, then stopped before reporting
/// it: the authority's head is still the package's.
fn accepted_and_stopped(name: &str) -> World {
    let world = World::new(name);
    assert_eq!(
        world.run(Point::BeforeApproval, false, &mut nothing).code,
        DONE
    );
    let exit = world.receive("package", true, &mut nothing);
    assert_eq!(exit.code, STOPPED, "the package is accepted");
    world
}

#[test]
fn n_rpl_01_a_package_accepted_before_is_refused() {
    let world = accepted_and_stopped("replay");
    let length = world.journal("destination", None).len();

    let exit = world.receive("package", false, &mut nothing);
    assert_eq!(exit.code, REFUSED);
    assert!(exit.stderr.contains("Replayed"), "{}", exit.stderr);
    assert_eq!(world.journal("destination", None).len(), length);
    assert_eq!(world.testbed().erp.writes_of("erp.requisition.submit"), 0);
}

#[test]
fn n_rbk_02_a_package_at_an_epoch_already_accepted_is_refused() {
    let world = accepted_and_stopped("epoch");
    let length = world.journal("destination", None).len();

    // The same contents, sealed again by the source: a valid package with
    // a new identifier, at the epoch the destination has already taken.
    let verified = world.opened();
    let state = verified.state.to_bytes();
    let journal: Vec<&[u8]> = verified.journal.iter().map(Vec::as_slice).collect();
    let artefacts: Vec<_> = verified
        .artefacts
        .iter()
        .map(|(digest, bytes)| (*digest, bytes.as_slice()))
        .collect();
    let contents = Contents {
        genesis: genesis(authority()),
        state: &state,
        checkpoint: verified.manifest.checkpoint,
        journal: &journal,
        artefacts: &artefacts,
        extensions: &[],
        created_at: verified.manifest.created_at,
    };
    let to = destination();
    let again = pas_package::seal(&contents, &source(), &to.destination, &mut OsRng).unwrap();
    fs::write(world.path("again"), &again).unwrap();
    let reopened = pas_package::open(
        &again,
        &to.secret,
        &Expect {
            genesis: genesis(authority()),
            me: to.destination,
            known: Some(world.record().head.with_authority(authority())),
        },
    )
    .unwrap();
    assert_ne!(reopened.manifest.package_id, verified.manifest.package_id);

    let exit = world.receive("again", false, &mut nothing);
    assert_eq!(exit.code, REFUSED);
    assert!(exit.stderr.contains("NotNewer"), "{}", exit.stderr);
    assert_eq!(world.journal("destination", None).len(), length);
}

#[test]
fn n_flt_07_a_half_written_package_is_not_taken_and_a_full_one_is_taken_once() {
    let world = World::new("half");
    assert_eq!(
        world.run(Point::BeforeApproval, false, &mut nothing).code,
        DONE
    );
    let whole = world.package();
    let package = world.opened().manifest.package_id;

    // The delivery stopped half way: the file holds half the package, and
    // a temporary file of an earlier copy is left in the destination's
    // directory.
    fs::write(world.path("half"), &whole[..whole.len() / 2]).unwrap();
    fs::create_dir_all(world.path("destination")).unwrap();
    fs::write(
        world.path("destination").join("package.partial"),
        &whole[..whole.len() / 3],
    )
    .unwrap();
    let exit = world.receive("half", false, &mut nothing);
    assert_eq!(exit.code, REFUSED);
    assert!(!world.path("destination").join("journal").exists());
    assert!(!world.path("destination").join("accepted").exists());

    // The complete redelivery is taken, once.
    world.testbed().approver.grant();
    assert_eq!(world.receive("package", false, &mut nothing).code, DONE);
    check_completed(&world, package);
    assert_eq!(world.receive("package", false, &mut nothing).code, REFUSED);
    assert_eq!(world.testbed().erp.writes_of("erp.requisition.submit"), 1);
}
