//! Two `pas-node` processes migrate the procurement agent at each of its
//! three migration points, against the testbed.
//!
//! The testbed runs in this process and serves each node over its standard
//! input and output. Its clock reads the times of the example's
//! observations when the ERP is read, so the state the source checkpoints
//! can be compared with the example's state at that point.

use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

use ed25519_dalek::SigningKey;
use enterprise_procurement::{Point, state};
use pas_conformance_testbed::wire::{self, Call, Reply};
use pas_conformance_testbed::{Approver, Authority, Clock, Erp, Fault, Testbed};
use pas_journal::envelope::Signer;
use pas_lease::authority::State as Lease;
use pas_lease::gateway::GatewayId;
use pas_model::memory::ArtefactRef;
use pas_model::{State, Timestamp, Value, decode_strict};
use pas_runtime_reference::keys::{Keys, PDF, genesis, sha256};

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

fn authority_key() -> SigningKey {
    SigningKey::from_bytes(&[0x09; 32])
}

fn principal() -> SigningKey {
    SigningKey::from_bytes(&[0x0c; 32])
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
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

fn testbed(clock: &Clock) -> Testbed {
    let mut authority = Authority::new(authority_key(), TERM, HANDOVER);
    authority
        .register(
            genesis(Signer::public_key(&authority_key())),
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
        authority,
        GATEWAY,
        erp,
        Approver::new(APPROVER),
        clock.clone(),
    )
}

/// Runs `pas-node` with `arguments`, serving it from `testbed` until it
/// exits; returns its exit status.
fn node(testbed: &Mutex<Testbed>, arguments: &[String]) -> i32 {
    let mut child = Command::new(env!("CARGO_BIN_EXE_pas-node"))
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut writer = BufWriter::new(child.stdin.take().unwrap());
    while let Some(frame) = wire::read_frame(&mut reader).unwrap() {
        let call = Call::decode(&frame).unwrap();
        let mut testbed = testbed.lock().unwrap();
        // The ERP is read when the example read it.
        if let Call::Erp { call, .. } = &call {
            let call = decode_strict::<pas_model::effect::ToolCall>(call).unwrap();
            match call.tool.0.as_str() {
                "erp.requisition.read" => testbed.clock().set(READ_AT),
                "erp.budget.read" => testbed.clock().set(BUDGET_AT),
                _ => {}
            }
        }
        let reply: Reply = testbed.handle(&call);
        // Time passes between two lease requests: the authority refuses a
        // request that is not later than the holder's last one.
        if matches!(call, Call::Lease(_)) {
            testbed.clock().advance(1);
        }
        drop(testbed);
        if wire::write_frame(&mut writer, &reply.encode()).is_err() {
            break;
        }
    }
    drop(writer);
    child.wait().unwrap().code().unwrap_or(-1)
}

struct Run {
    root: PathBuf,
    testbed: Mutex<Testbed>,
}

impl Run {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "pas-node-{name}-{}-{}",
            std::process::id(),
            hex(&pas_runtime_reference::keys::random16()[..4])
        ));
        std::fs::create_dir_all(&root).unwrap();
        Self {
            root,
            testbed: Mutex::new(testbed(&Clock::new(READ_AT - 60_000))),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    fn common(&self, dir: &str, instance: &[u8; 16]) -> Vec<String> {
        [
            "--dir".into(),
            self.path(dir).display().to_string(),
            "--package".into(),
            self.path("package").display().to_string(),
            "--authority".into(),
            hex(&Signer::public_key(&authority_key())),
            "--gateway".into(),
            hex(&GATEWAY),
            "--instance".into(),
            hex(instance),
        ]
        .into()
    }

    fn run(&self, point: Point, abort: bool) -> i32 {
        let keys = Keys::from_seed(&DESTINATION_SEED);
        let destination = keys.destination;
        // What PAS-0003 §3.1 asks of the operator and of the destination.
        std::fs::write(
            self.path("allow"),
            format!(
                "{} {}\n",
                hex(&destination.signing),
                hex(&destination.encryption)
            ),
        )
        .unwrap();
        let statement = pas_migration::Statement {
            destination,
            policy: state(point).trust.policy.digest,
            components: vec![("pas-node".into(), "test".into())],
            issued_at: pas_model::Timestamp(READ_AT),
        };
        let mut signed = vec![0u8; 1024];
        let length = statement.sign(&keys.signer, &mut signed).unwrap();
        std::fs::write(self.path("statement"), &signed[..length]).unwrap();
        let mut arguments = vec!["run".to_string()];
        arguments.extend(self.common("source", &SOURCE_INSTANCE));
        arguments.extend([
            "--allow".into(),
            self.path("allow").display().to_string(),
            "--statement".into(),
            self.path("statement").display().to_string(),
            "--migrate-at".into(),
            point.name().into(),
            "--to-sign".into(),
            hex(&destination.signing),
            "--to-encrypt".into(),
            hex(&destination.encryption),
        ]);
        if abort {
            arguments.push("--abort".into());
        }
        node(&self.testbed, &arguments)
    }

    fn receive(&self) -> i32 {
        let mut arguments = vec!["receive".to_string()];
        arguments.extend(self.common("destination", &DESTINATION_INSTANCE));
        arguments.extend(["--seed".into(), hex(&DESTINATION_SEED)]);
        node(&self.testbed, &arguments)
    }

    fn state(&self, dir: &str) -> State {
        State::from_bytes(&std::fs::read(self.path(dir).join("state")).unwrap()).unwrap()
    }

    fn testbed(&self) -> std::sync::MutexGuard<'_, Testbed> {
        self.testbed.lock().unwrap()
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// The members of `built` that differ from the example's state at `point`,
/// the artefact aside: the runtime carries real bytes for the PDF.
fn differences(built: &State, point: Point) -> Vec<&'static str> {
    let mut expected = state(point);
    expected.world.artefacts = vec![ArtefactRef {
        digest: sha256(PDF),
        media_type: "application/pdf".into(),
        size: PDF.len() as u64,
        name: Some("PR-1042.pdf".into()),
    }];
    let mut differ = Vec::new();
    let mut compare = |name, same: bool| {
        if !same {
            differ.push(name);
        }
    };
    compare("as_of", built.as_of == expected.as_of);
    compare("identity", built.identity == expected.identity);
    compare("intent", built.intent == expected.intent);
    compare("execution", built.execution == expected.execution);
    compare("memory", built.memory == expected.memory);
    compare("world", built.world == expected.world);
    compare("capabilities", built.capabilities == expected.capabilities);
    compare("transactions", built.transactions == expected.transactions);
    compare("trust", built.trust == expected.trust);
    compare("resources", built.resources == expected.resources);
    compare("bound", built.bound == expected.bound);
    compare("whole", *built == expected);
    differ
}

/// What every completed migration leaves behind.
fn check_completed(run: &Run) {
    let destination = Keys::from_seed(&DESTINATION_SEED).destination;
    let testbed = run.testbed();
    assert_eq!(testbed.erp.writes_of("erp.requisition.submit"), 1);
    assert_eq!(testbed.erp.writes_of("erp.audit.append"), 1);
    assert_eq!(testbed.approver.decided().len(), 1);
    assert!(testbed.approver.decided()[0].2);
    let record = testbed
        .authority
        .inspect(&genesis([0; 32]).journal)
        .copied()
        .unwrap();
    assert_eq!(record.epoch, 2);
    assert_eq!(record.writer, destination.signing);
    assert!(
        matches!(record.state, Lease::Active { instance, .. } if instance == DESTINATION_INSTANCE)
    );
    drop(testbed);
    let finished = run.state("destination");
    assert!(finished.execution.cursor.is_none());
    assert_eq!(finished.resources.budgets[0].consumed, 480_000);
}

fn migrate(name: &str, point: Point, prepare: impl FnOnce(&mut Testbed)) -> Run {
    let run = Run::new(name);
    prepare(&mut run.testbed());
    assert_eq!(run.run(point, false), 0, "source");
    let built = run.state("source");
    assert_eq!(differences(&built, point), Vec::<&str>::new());
    run.testbed().approver.grant();
    assert_eq!(run.receive(), 0, "destination");
    check_completed(&run);
    run
}

#[test]
fn migrates_before_approval() {
    migrate("before", Point::BeforeApproval, |_| {});
}

#[test]
fn migrates_while_approval_is_pending() {
    migrate("awaiting", Point::AwaitingApproval, |_| {});
}

#[test]
fn migrates_during_submission_after_the_erp_committed() {
    // N-DUP-01: the ERP made the submission, its answer was lost; the
    // destination finds it by key and does not submit again.
    migrate("committed", Point::DuringSubmission, |testbed| {
        testbed.approver.grant();
        testbed.erp.fail_next_write(Fault::LoseReply);
    });
}

#[test]
fn migrates_during_submission_that_never_arrived() {
    migrate("lost", Point::DuringSubmission, |testbed| {
        testbed.approver.grant();
        testbed.erp.fail_next_write(Fault::NeverArrives);
    });
}

#[test]
fn an_aborted_handover_leaves_the_agent_with_the_source() {
    let run = Run::new("abort");
    run.testbed().approver.grant();
    assert_eq!(run.run(Point::BeforeApproval, true), 0, "source");
    {
        let testbed = run.testbed();
        assert_eq!(testbed.erp.writes_of("erp.requisition.submit"), 1);
        let record = testbed
            .authority
            .inspect(&genesis([0; 32]).journal)
            .copied()
            .unwrap();
        assert_eq!(record.epoch, 3);
        assert_eq!(
            record.writer,
            Signer::public_key(&pas_runtime_reference::keys::source())
        );
    }
    // The destination's package no longer leads to the authority's head.
    assert_eq!(run.receive(), 2, "destination");
    assert_eq!(run.testbed().erp.writes_of("erp.requisition.submit"), 1);
    assert!(!Path::new(&run.path("destination").join("state")).exists());
}
