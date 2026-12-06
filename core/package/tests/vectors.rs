//! The published test vectors in `specification/vectors/package`.
//!
//! The vectors are generated here from fixed keys and fixed randomness. The
//! tests check that the file in the repository is exactly what this
//! implementation produces, and that this implementation accepts the valid
//! packages and refuses each invalid one at the step the file gives.
//!
//! To write the file again after a deliberate change of format:
//!
//! ```text
//! PAS_WRITE_VECTORS=1 cargo test -p pas-package --test vectors
//! ```

mod common;

use std::fmt::Write as _;
use std::path::PathBuf;

use common::{
    PDF, TestRng, build, destination, destination_signer, example_state, genesis, sha256, source,
    x25519,
};
use enterprise_procurement::Point;
use pas_journal::envelope::{self, Signer};
use pas_model::Digest;
use pas_package::format::{self, CONTEXT_MANIFEST, SectionKind};
use pas_package::open::{Error, Expect};
use pas_package::seal::{self, Contents, encrypt};
use pas_package::{Destination, open};

const CREATED_AT: u64 = 1_800_000_000_123;

/// The name of the extension the valid package with an extension carries.
const BACKUP_NAME: &str = "db-backup.stoolap";
/// Its content: what a storage engine's files might hold, including
/// something that looks like a secret. No verifier reads it.
const BACKUP: &[u8] = b"stoolap directory archive with sk-live-0123456789 inside";

/// What a verifier must conclude about a vector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Accept,
    /// Refused at this step of PAS-0002, section 7.
    Refuse(u8),
}

impl Outcome {
    fn label(self) -> String {
        match self {
            Self::Accept => "accept".into(),
            Self::Refuse(step) => format!("step-{step}"),
        }
    }
}

struct Vector {
    name: &'static str,
    outcome: Outcome,
    bytes: Vec<u8>,
}

/// A journal of the example up to `point`, a checkpoint that names `state`,
/// and a lease transfer to the destination.
struct Fixture {
    built: common::Built,
}

impl Fixture {
    fn new(point: Point) -> Self {
        Self::with_state(point, example_state(point).to_bytes())
    }

    fn with_state(point: Point, state: Vec<u8>) -> Self {
        Self {
            built: build(point, state, true),
        }
    }

    fn sections(&self, state: &[u8], artefacts: bool) -> Vec<(SectionKind, Vec<u8>)> {
        let journal = self.built.journal();
        let mut sections = vec![
            (SectionKind::State, state.to_vec()),
            (SectionKind::Journal, format::encode_byte_list(&journal)),
        ];
        if artefacts {
            sections.push((
                SectionKind::Artefacts,
                format::encode_artefacts(&[(sha256(PDF), PDF)]),
            ));
        }
        sections
    }

    /// Seals with the packer, which checks the package first.
    fn seal(&self, extensions: &[(&str, &[u8])]) -> Vec<u8> {
        let journal = self.built.journal();
        let artefacts: [(Digest, &[u8]); 1] = [(sha256(PDF), PDF)];
        let contents = Contents {
            genesis: genesis(),
            state: &self.built.state,
            checkpoint: self.built.checkpoint,
            journal: &journal,
            artefacts: &artefacts,
            extensions,
            created_at: CREATED_AT,
        };
        seal::seal(&contents, &source(), &destination().0, &mut TestRng(1)).expect("valid")
    }

    /// An inner file the source signs without the packer's check.
    fn forge(
        &self,
        sections: &[(SectionKind, Vec<u8>)],
        signer: &dyn Signer,
        to: Destination,
    ) -> Vec<u8> {
        forge(
            sections,
            &self.built.journal(),
            self.built.checkpoint,
            signer,
            to,
        )
    }
}

/// Builds an inner file by hand: a manifest listing `sections`, whose head
/// is the position after `head_journal`, signed by `signer`.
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

/// Encrypts an inner file for the destination.
fn reseal(inner: &[u8]) -> Vec<u8> {
    encrypt(inner, &destination().0.encryption, &mut TestRng(2)).unwrap()
}

/// An inner file whose `index`th part is changed after signing: 0 is the
/// signed manifest, 1 and on are the sections.
fn alter(inner: &[u8], index: usize) -> Vec<u8> {
    let parts = format::decode_inner(inner).unwrap();
    let mut manifest = parts.signed_manifest.to_vec();
    let mut sections: Vec<Vec<u8>> = parts.sections.iter().map(|s| s.to_vec()).collect();
    let target = if index == 0 {
        &mut manifest
    } else {
        &mut sections[index - 1]
    };
    let last = target.len() - 1;
    target[last] ^= 1;
    let borrowed: Vec<&[u8]> = sections.iter().map(Vec::as_slice).collect();
    format::encode_inner(&manifest, &borrowed)
}

/// Every vector, in the order of the file.
fn vectors() -> Vec<Vector> {
    let point = Point::BeforeApproval;
    let fixture = Fixture::new(point);
    let state = &fixture.built.state;
    let me = destination().0;
    let honest = fixture.forge(&fixture.sections(state, true), &source(), me);
    let (_, other_public) = x25519(10);
    let elsewhere = Destination {
        signing: me.signing,
        encryption: other_public,
    };

    let mut out = vec![
        Vector {
            name: "valid",
            outcome: Outcome::Accept,
            bytes: fixture.seal(&[]),
        },
        Vector {
            name: "extension",
            outcome: Outcome::Accept,
            bytes: fixture.seal(&[(BACKUP_NAME, BACKUP)]),
        },
        Vector {
            name: "recipient",
            outcome: Outcome::Refuse(1),
            bytes: encrypt(&honest, &other_public, &mut TestRng(3)).unwrap(),
        },
        Vector {
            name: "ciphertext",
            outcome: Outcome::Refuse(1),
            bytes: {
                let mut bytes = reseal(&honest);
                let last = bytes.len() - 1;
                bytes[last] ^= 1;
                bytes
            },
        },
        Vector {
            name: "destination",
            outcome: Outcome::Refuse(3),
            bytes: reseal(&fixture.forge(&fixture.sections(state, true), &source(), elsewhere)),
        },
        Vector {
            name: "manifest-signature",
            outcome: Outcome::Refuse(3),
            bytes: reseal(&alter(&honest, 0)),
        },
        Vector {
            name: "section",
            outcome: Outcome::Refuse(4),
            bytes: reseal(&alter(&honest, 1)),
        },
        Vector {
            name: "journal-cut",
            outcome: Outcome::Refuse(5),
            bytes: {
                let journal = fixture.built.journal();
                let mut sections = fixture.sections(state, true);
                sections[1].1 = format::encode_byte_list(&journal[..journal.len() - 1]);
                reseal(&fixture.forge(&sections, &source(), me))
            },
        },
        Vector {
            name: "signer",
            outcome: Outcome::Refuse(6),
            bytes: reseal(&fixture.forge(
                &fixture.sections(state, true),
                &destination_signer(),
                me,
            )),
        },
    ];

    // Step 7: the state has a thirteenth member, at key 12, holding an API
    // key: bound state, for which the schema has no member.
    let mut bound = state.clone();
    assert_eq!(bound[0], 0xac, "the state is a map of twelve members");
    bound[0] = 0xad;
    bound.push(0x0c);
    let secret = b"sk-live-0123456789";
    bound.push(0x40 | secret.len() as u8);
    bound.extend_from_slice(secret);
    let with_bound = Fixture::with_state(point, bound.clone());
    out.push(Vector {
        name: "bound-member",
        outcome: Outcome::Refuse(7),
        bytes: reseal(&with_bound.forge(&with_bound.sections(&bound, true), &source(), me)),
    });

    // Step 8: a valid state of another point, which the checkpoint does
    // not name.
    let other = example_state(Point::AwaitingApproval).to_bytes();
    out.push(Vector {
        name: "checkpoint",
        outcome: Outcome::Refuse(8),
        bytes: reseal(&fixture.forge(&fixture.sections(&other, true), &source(), me)),
    });

    // Step 9: the checkpoint names a state that leaves out the announced
    // submission (PAS-0001, section 6, rule 2).
    let mut hiding = example_state(Point::DuringSubmission);
    hiding.transactions.effects.pop();
    hiding.execution.plan[3].status = pas_model::task::StepStatus::Pending;
    hiding.execution.approvals[0].used_by = None;
    hiding.check().unwrap();
    let hiding = hiding.to_bytes();
    let hidden = Fixture::with_state(Point::DuringSubmission, hiding.clone());
    out.push(Vector {
        name: "agreement",
        outcome: Outcome::Refuse(9),
        bytes: reseal(&hidden.forge(&hidden.sections(&hiding, true), &source(), me)),
    });

    // Step 10: the state names the PDF; the package does not carry it.
    out.push(Vector {
        name: "artefact-missing",
        outcome: Outcome::Refuse(10),
        bytes: reseal(&fixture.forge(&fixture.sections(state, false), &source(), me)),
    });
    out
}

/// The steps of PAS-0002, section 7, an error of this implementation may
/// have been reported at.
fn steps(error: &Error) -> &'static [u8] {
    match error {
        Error::Envelope(_) | Error::NotEncryptedForMe | Error::Decrypt => &[1],
        Error::Inner(_) => &[2],
        Error::ManifestEnvelope(_)
        | Error::Manifest(_)
        | Error::NotForMe
        | Error::WrongAgent
        | Error::HeadMismatch => &[3],
        Error::Sections | Error::Section(_) => &[4],
        Error::Journal(_) | Error::EmptyJournal => &[5],
        // One error for a signature that does not verify (step 3) and for
        // a signer that is not the last writer (step 6).
        Error::ManifestSignature => &[3, 6],
        Error::Content(_) | Error::State(_) => &[7],
        Error::Checkpoint => &[8],
        Error::Agreement(_) => &[9],
        Error::Artefacts => &[10],
        Error::Extensions => &[11],
    }
}

fn render(vectors: &[Vector]) -> String {
    let mut text = String::new();
    for vector in vectors {
        let mut hex = String::with_capacity(vector.bytes.len() * 2);
        for byte in &vector.bytes {
            write!(hex, "{byte:02x}").unwrap();
        }
        writeln!(text, "{} {} {hex}", vector.name, vector.outcome.label()).unwrap();
    }
    text
}

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../specification/vectors/package/packages.txt")
}

#[test]
fn the_published_vectors_are_what_this_implementation_produces() {
    let text = render(&vectors());
    if std::env::var_os("PAS_WRITE_VECTORS").is_some() {
        std::fs::write(path(), &text).unwrap();
    }
    let published = std::fs::read_to_string(path()).expect("the vector file");
    assert!(
        published == text,
        "specification/vectors/package/packages.txt is out of date"
    );
}

#[test]
fn the_vectors_are_generated_the_same_way_twice() {
    assert_eq!(render(&vectors()), render(&vectors()));
}

#[test]
fn this_implementation_accepts_and_refuses_the_vectors_as_published() {
    let expect = Expect {
        genesis: genesis(),
        me: destination().0,
        known: None,
    };
    let secret = destination().1;
    for vector in vectors() {
        let opened = open(&vector.bytes, &secret, &expect);
        match (vector.outcome, &opened) {
            (Outcome::Accept, Ok(_)) => {}
            (Outcome::Refuse(expected), Err(error)) => {
                assert!(
                    steps(error).contains(&expected),
                    "{}: refused with {error}",
                    vector.name
                );
            }
            _ => panic!(
                "{}: expected {:?}, got {:?}",
                vector.name,
                vector.outcome,
                opened.err()
            ),
        }
    }
}

#[test]
fn the_extension_is_carried_and_is_not_state() {
    let vectors = vectors();
    let secret = destination().1;
    let expect = Expect {
        genesis: genesis(),
        me: destination().0,
        known: None,
    };
    let plain = open(&vectors[0].bytes, &secret, &expect).unwrap();
    let extended = open(&vectors[1].bytes, &secret, &expect).unwrap();
    assert_eq!(
        extended.extensions,
        vec![(BACKUP_NAME.to_string(), BACKUP.to_vec())]
    );
    assert_eq!(extended.state, plain.state);
}
