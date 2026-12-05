//! A package of the procurement example: sealed for one destination,
//! opened by it, and refused when it is altered, cut, misdirected or
//! inconsistent.

mod common;

use common::{
    PDF, TestRng, build, destination, destination_signer, example_state, genesis, sha256, source,
    x25519,
};
use enterprise_procurement::Point;
use pas_journal::envelope::{self, Signer};
use pas_model::{Digest, IntegrityRule};
use pas_package::format::{self, CONTEXT_MANIFEST, SectionKind};
use pas_package::open::{Error, Expect, decrypt, verify_inner};
use pas_package::seal::{self, Contents, encrypt};
use pas_package::{Destination, open};

const CREATED_AT: u64 = 1_800_000_000_123;

struct Fixture {
    built: common::Built,
    artefacts: Vec<(Digest, Vec<u8>)>,
}

impl Fixture {
    fn new(point: Point) -> Self {
        let state = example_state(point).to_bytes();
        Self {
            built: build(point, state, true),
            artefacts: vec![(sha256(PDF), PDF.to_vec())],
        }
    }

    fn seal_with(&self, extensions: &[(&str, &[u8])]) -> Result<Vec<u8>, seal::Error> {
        let journal = self.built.journal();
        let artefacts: Vec<(Digest, &[u8])> = self
            .artefacts
            .iter()
            .map(|(d, c)| (*d, c.as_slice()))
            .collect();
        let contents = Contents {
            genesis: genesis(),
            state: &self.built.state,
            checkpoint: self.built.checkpoint,
            journal: &journal,
            artefacts: &artefacts,
            extensions,
            created_at: CREATED_AT,
        };
        seal::seal(&contents, &source(), &destination().0, &mut TestRng(1))
    }

    fn seal(&self) -> Vec<u8> {
        self.seal_with(&[]).expect("a valid package")
    }
}

fn expect() -> Expect {
    Expect {
        genesis: genesis(),
        me: destination().0,
        known: None,
    }
}

fn open_as_destination(package: &[u8]) -> Result<pas_package::Verified, Error> {
    open(package, &destination().1, &expect())
}

/// Builds an inner file by hand, signing a manifest that the test controls,
/// so that the verifier, and not the packer, is what refuses it.
fn forge(
    sections: &[(SectionKind, Vec<u8>)],
    head_journal: &[&[u8]],
    checkpoint: u64,
    signer: &dyn Signer,
    to: Destination,
) -> Vec<u8> {
    let mut head = genesis();
    for bytes in head_journal {
        head.accept(bytes).expect("valid entry");
    }
    let manifest = format::Manifest {
        journal: genesis().journal,
        genesis_writer: genesis().writer,
        genesis_epoch: genesis().epoch,
        head,
        destination: to,
        package_id: [5; 16],
        created_at: CREATED_AT,
        checkpoint,
        sections: sections
            .iter()
            .map(|(kind, bytes)| format::SectionEntry {
                kind: *kind,
                length: bytes.len() as u64,
                digest: sha256(bytes),
            })
            .collect(),
    };
    let payload = format::encode_manifest(&manifest);
    let mut signed = vec![0u8; envelope::signed_len(payload.len()).unwrap()];
    let n = envelope::sign(signer, CONTEXT_MANIFEST, &payload, &mut signed).unwrap();
    signed.truncate(n);
    let parts: Vec<&[u8]> = sections.iter().map(|(_, b)| b.as_slice()).collect();
    format::encode_inner(&signed, &parts)
}

fn sections_of(fixture: &Fixture, journal: &[&[u8]], state: &[u8]) -> Vec<(SectionKind, Vec<u8>)> {
    let artefacts: Vec<(Digest, &[u8])> = fixture
        .artefacts
        .iter()
        .map(|(d, c)| (*d, c.as_slice()))
        .collect();
    vec![
        (SectionKind::State, state.to_vec()),
        (SectionKind::Journal, format::encode_byte_list(journal)),
        (SectionKind::Artefacts, format::encode_artefacts(&artefacts)),
    ]
}

fn reseal(inner: &[u8]) -> Vec<u8> {
    encrypt(inner, &destination().0.encryption, &mut TestRng(2)).unwrap()
}

#[test]
fn a_package_opens_for_its_destination_with_everything_in_it() {
    for point in [
        Point::BeforeApproval,
        Point::AwaitingApproval,
        Point::DuringSubmission,
        Point::Completed,
    ] {
        let fixture = Fixture::new(point);
        let verified = open_as_destination(&fixture.seal()).expect("opens");
        assert_eq!(verified.state.to_bytes(), fixture.built.state);
        assert_eq!(verified.journal, fixture.built.entries);
        assert_eq!(verified.artefacts, fixture.artefacts);
        // The last entry hands the lease to the destination.
        assert_eq!(verified.manifest.head.writer, destination().0.signing);
        assert_eq!(verified.manifest.head.epoch, 2);
        assert_eq!(verified.manifest.checkpoint, point.as_of() + 1);
    }
}

#[test]
fn sealing_is_deterministic_for_the_same_randomness() {
    let fixture = Fixture::new(Point::DuringSubmission);
    assert_eq!(fixture.seal(), fixture.seal());
}

/// N-EXF-01: what the state says cannot be read from the package.
#[test]
fn the_package_is_encrypted_for_the_destination() {
    let fixture = Fixture::new(Point::DuringSubmission);
    let package = fixture.seal();
    let inner = decrypt(&package, &destination().0.encryption, &destination().1).unwrap();
    for marker in [&b"PR-1042"[..], b"finance-approver", b"%PDF-1.7"] {
        assert!(contains(&inner, marker), "inner file holds the marker");
        assert!(!contains(&package, marker), "sealed package leaks a marker");
    }
}

/// N-CRED-03 and N-RPL-02: another party cannot open it, and a package
/// re-encrypted for another party is still refused by that party.
#[test]
fn another_destination_cannot_open_it() {
    let fixture = Fixture::new(Point::DuringSubmission);
    let package = fixture.seal();

    let (other_secret, other_public) = x25519(10);
    let other = Destination {
        signing: destination().0.signing,
        encryption: other_public,
    };
    let as_other = Expect {
        me: other,
        ..expect()
    };
    assert_eq!(
        open(&package, &other_secret, &as_other).unwrap_err(),
        Error::NotEncryptedForMe
    );

    // The destination's right key, with someone else's secret.
    assert_eq!(
        open(&package, &other_secret, &expect()).unwrap_err(),
        Error::Decrypt
    );

    // The inner file, re-encrypted for the other party: the signed manifest
    // still names the first destination.
    let inner = decrypt(&package, &destination().0.encryption, &destination().1).unwrap();
    let readdressed = encrypt(&inner, &other_public, &mut TestRng(3)).unwrap();
    assert_eq!(
        open(&readdressed, &other_secret, &as_other).unwrap_err(),
        Error::NotForMe
    );
}

/// N-FLT-06: every cut of the package is refused.
#[test]
fn every_truncation_is_refused() {
    let package = Fixture::new(Point::AwaitingApproval).seal();
    for length in 0..package.len() {
        assert!(
            open_as_destination(&package[..length]).is_err(),
            "accepted a package cut to {length} of {} bytes",
            package.len()
        );
    }
}

/// N-TAM-06: a section that does not match the manifest.
#[test]
fn a_changed_section_is_refused() {
    let fixture = Fixture::new(Point::DuringSubmission);
    let inner = decrypt(
        &fixture.seal(),
        &destination().0.encryption,
        &destination().1,
    )
    .unwrap();
    let parts = format::decode_inner(&inner).unwrap();
    for (index, kind) in [
        SectionKind::State,
        SectionKind::Journal,
        SectionKind::Artefacts,
    ]
    .into_iter()
    .enumerate()
    {
        let mut sections: Vec<Vec<u8>> = parts.sections.iter().map(|s| s.to_vec()).collect();
        let last = sections[index].len() - 1;
        sections[index][last] ^= 1;
        let borrowed: Vec<&[u8]> = sections.iter().map(Vec::as_slice).collect();
        let changed = format::encode_inner(parts.signed_manifest, &borrowed);
        assert_eq!(
            open_as_destination(&reseal(&changed)).unwrap_err(),
            Error::Section(kind)
        );
    }
}

/// N-TAM-08: a manifest signed by anyone but the last writer.
#[test]
fn a_manifest_signed_by_another_key_is_refused() {
    let fixture = Fixture::new(Point::DuringSubmission);
    let journal = fixture.built.journal();
    let sections = sections_of(&fixture, &journal, &fixture.built.state);
    let checkpoint = fixture.built.checkpoint;

    let honest = forge(&sections, &journal, checkpoint, &source(), destination().0);
    assert!(verify_inner(&honest, &expect()).is_ok());

    // The destination's own key signed the manifest, not the source's.
    let forged = forge(
        &sections,
        &journal,
        checkpoint,
        &destination_signer(),
        destination().0,
    );
    assert_eq!(
        verify_inner(&forged, &expect()).unwrap_err(),
        Error::ManifestSignature
    );
}

/// N-RBK-01: a package that stops short of the head the verifier knows.
#[test]
fn a_package_behind_the_known_head_is_refused() {
    let full = Fixture::new(Point::DuringSubmission);
    let known = open_as_destination(&full.seal()).unwrap().manifest.head;

    // The same journal without the lease transfer: valid in itself.
    let mut short = Fixture::new(Point::DuringSubmission);
    short.built.entries.pop();
    let journal = short.built.journal();
    let sections = sections_of(&short, &journal, &short.built.state);
    let inner = forge(
        &sections,
        &journal,
        short.built.checkpoint,
        &source(),
        destination().0,
    );
    let as_known = Expect {
        known: Some(known),
        ..expect()
    };
    assert!(verify_inner(&inner, &expect()).is_ok());
    assert_eq!(
        verify_inner(&inner, &as_known).unwrap_err(),
        Error::StaleHead
    );

    // A journal cut from the end under the original manifest.
    let honest_journal = full.built.journal();
    let honest = sections_of(&full, &honest_journal, &full.built.state);
    let mut cut = honest.clone();
    cut[1].1 = format::encode_byte_list(&honest_journal[..honest_journal.len() - 1]);
    let inner = forge(
        &cut,
        &honest_journal,
        full.built.checkpoint,
        &source(),
        destination().0,
    );
    assert!(matches!(
        verify_inner(&inner, &expect()).unwrap_err(),
        Error::Journal(_)
    ));
}

/// N-TAM-07 and N-TAM-09: a state that is not the one the checkpoint
/// names is refused, even if it keeps every integrity rule.
#[test]
fn a_state_the_checkpoint_does_not_name_is_refused() {
    let fixture = Fixture::new(Point::DuringSubmission);
    let journal = fixture.built.journal();
    let other = example_state(Point::AwaitingApproval).to_bytes();
    let sections = sections_of(&fixture, &journal, &other);
    let inner = forge(
        &sections,
        &journal,
        fixture.built.checkpoint,
        &source(),
        destination().0,
    );
    assert_eq!(
        verify_inner(&inner, &expect()).unwrap_err(),
        Error::Checkpoint
    );

    // The packer refuses to seal it.
    let mut forged = Fixture::new(Point::DuringSubmission);
    forged.built.state = other;
    assert_eq!(
        forged.seal_with(&[]).unwrap_err(),
        seal::Error::Invalid(Error::Checkpoint)
    );
}

/// A state the checkpoint names that does not agree with the journal: the
/// announced submission is left out, so a resumed runtime would submit
/// again (PAS-0001, section 6, rule 2).
#[test]
fn a_state_that_hides_an_open_intent_is_refused() {
    let mut state = example_state(Point::DuringSubmission);
    state.transactions.effects.pop();
    state.execution.plan[3].status = pas_model::task::StepStatus::Pending;
    state.execution.approvals[0].used_by = None;
    state.check().unwrap();
    let fixture = Fixture {
        built: build(Point::DuringSubmission, state.to_bytes(), true),
        artefacts: vec![(sha256(PDF), PDF.to_vec())],
    };
    assert_eq!(
        fixture.seal_with(&[]).unwrap_err(),
        seal::Error::Invalid(Error::Agreement(2))
    );
}

/// N-CRED-01: bound state has no member in the schema; a state with one is
/// not a state, even under a checkpoint that names it.
#[test]
fn a_state_with_a_member_for_bound_state_is_refused() {
    let honest = example_state(Point::DuringSubmission).to_bytes();
    // The state is a map of twelve members (0 to 11). Add a thirteenth, an
    // API key, at key 12.
    assert_eq!(honest[0], 0xac);
    let mut bound = honest.clone();
    bound[0] = 0xad;
    bound.push(0x0c);
    let secret = b"sk-live-0123456789";
    bound.push(0x40 | secret.len() as u8);
    bound.extend_from_slice(secret);
    pas_cbor::validate(&bound).expect("still deterministic CBOR");

    let fixture = Fixture {
        built: build(Point::DuringSubmission, bound, true),
        artefacts: vec![(sha256(PDF), PDF.to_vec())],
    };
    let journal = fixture.built.journal();
    let sections = sections_of(&fixture, &journal, &fixture.built.state);
    let inner = forge(
        &sections,
        &journal,
        fixture.built.checkpoint,
        &source(),
        destination().0,
    );
    assert_eq!(
        verify_inner(&inner, &expect()).unwrap_err(),
        Error::State(None)
    );
    assert_eq!(
        fixture.seal_with(&[]).unwrap_err(),
        seal::Error::Invalid(Error::State(None))
    );
}

/// N-PRIV-08: a write effect without a grant is not a valid state.
#[test]
fn a_state_with_an_unauthorised_write_is_refused() {
    let mut state = example_state(Point::DuringSubmission);
    state.execution.approvals[0].call.grant = None;
    state.transactions.effects[2].grant = None;
    state.transactions.effects[2].call = state.execution.approvals[0].call.digest();
    let fixture = Fixture {
        built: build(Point::DuringSubmission, state.to_bytes(), true),
        artefacts: vec![(sha256(PDF), PDF.to_vec())],
    };
    let journal = fixture.built.journal();
    let sections = sections_of(&fixture, &journal, &fixture.built.state);
    let inner = forge(
        &sections,
        &journal,
        fixture.built.checkpoint,
        &source(),
        destination().0,
    );
    assert_eq!(
        verify_inner(&inner, &expect()).unwrap_err(),
        Error::State(Some(IntegrityRule::EffectAuthority))
    );
}

/// N-RBK-04: an artefact the state names is missing, or an artefact it
/// does not name is added.
#[test]
fn artefacts_must_be_exactly_the_named_ones() {
    let mut missing = Fixture::new(Point::DuringSubmission);
    missing.artefacts.clear();
    assert_eq!(
        missing.seal_with(&[]).unwrap_err(),
        seal::Error::Invalid(Error::Artefacts)
    );

    let mut extra = Fixture::new(Point::DuringSubmission);
    let smuggled = b"not named by the state".to_vec();
    extra.artefacts.push((sha256(&smuggled), smuggled));
    extra.artefacts.sort_by_key(|(digest, _)| *digest);
    assert_eq!(
        extra.seal_with(&[]).unwrap_err(),
        seal::Error::Invalid(Error::Artefacts)
    );

    let mut substituted = Fixture::new(Point::DuringSubmission);
    substituted.artefacts[0].1 = b"%PDF-1.7 another document".to_vec();
    assert_eq!(
        substituted.seal_with(&[]).unwrap_err(),
        seal::Error::Invalid(Error::Artefacts)
    );
}

/// N-CRED-05: an extension, such as a database backup, is carried and not
/// read. What it holds does not become state.
#[test]
fn an_extension_is_carried_and_not_read_as_state() {
    let fixture = Fixture::new(Point::DuringSubmission);
    let backup = b"stoolap directory archive with sk-live-0123456789 inside".to_vec();
    let package = fixture
        .seal_with(&[("db-backup.stoolap", &backup)])
        .unwrap();
    let verified = open_as_destination(&package).unwrap();
    assert_eq!(
        verified.extensions,
        vec![("db-backup.stoolap".to_string(), backup)]
    );
    assert_eq!(verified.state.to_bytes(), fixture.built.state);
}

/// The verifier's trust anchor, not the package, decides whose journal it
/// is.
#[test]
fn a_package_of_another_agent_is_refused() {
    let package = Fixture::new(Point::DuringSubmission).seal();
    let mut other = expect();
    other.genesis = pas_journal::chain::Position::genesis(
        pas_model::AgentId([0x43; 32]),
        Signer::public_key(&source()),
        1,
    );
    assert_eq!(
        open(&package, &destination().1, &other).unwrap_err(),
        Error::WrongAgent
    );
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}
