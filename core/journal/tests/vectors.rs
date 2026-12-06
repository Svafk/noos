//! The published test vectors in `specification/vectors/journal`.
//!
//! The vectors are generated here from fixed keys. The tests check that the
//! files in the repository are exactly what this implementation produces,
//! that the valid journal verifies from the bytes in the file, and that
//! every invalid vector is rejected for the stated reason.
//!
//! To write the files again after a deliberate change of format:
//!
//! ```text
//! PAS_WRITE_VECTORS=1 cargo test -p pas-journal --test vectors
//! ```

use std::fmt::Write as _;
use std::path::PathBuf;

use ed25519_dalek::SigningKey;
use pas_journal::cbor::{self, Encoder};
use pas_journal::certificate::{self, Certificate, Reason};
use pas_journal::chain::{self, Position};
use pas_journal::dump::write_entry;
use pas_journal::entry::{self, Body, Entry, Header, Kind};
use pas_journal::envelope::{self, CONTEXT_JOURNAL_ENTRY, Signer};
use pas_model::{AgentId, Digest, EffectClass, IdempotencyKey, Timestamp};

/// The agent the vector journal belongs to: the bytes 00 to 1f.
fn agent() -> AgentId {
    AgentId(core::array::from_fn(|index| index as u8))
}

/// The first writer: the Ed25519 key whose 32-byte seed is all 07.
fn writer_a() -> SigningKey {
    SigningKey::from_bytes(&[0x07; 32])
}

/// The second writer: the Ed25519 key whose 32-byte seed is all 08.
fn writer_b() -> SigningKey {
    SigningKey::from_bytes(&[0x08; 32])
}

/// The lease authority: the Ed25519 key whose 32-byte seed is all 09.
fn authority() -> SigningKey {
    SigningKey::from_bytes(&[0x09; 32])
}

const FIRST_EPOCH: u64 = 1;
const SECOND_EPOCH: u64 = 2;
const KEY: IdempotencyKey = IdempotencyKey([0x1d; 16]);
/// Illustrative content, `{0: "hello"}`. The journal does not interpret it.
const CONTENT: &[u8] = &[0xa1, 0x00, 0x65, b'h', b'e', b'l', b'l', b'o'];
/// The encoding of the identity point of Ed25519, which has small order.
const SMALL_ORDER_KEY: [u8; 32] = {
    let mut key = [0u8; 32];
    key[0] = 1;
    key
};

fn genesis() -> Position {
    Position::genesis(agent(), Signer::public_key(&writer_a()), FIRST_EPOCH)
        .with_authority(Signer::public_key(&authority()))
}

fn at(seq: u64) -> Timestamp {
    Timestamp(1_800_000_000_000 + seq)
}

fn seal(entry: &Entry<'_>, key: &SigningKey) -> Vec<u8> {
    let mut scratch = [0u8; 1024];
    let mut out = [0u8; 1024];
    let length = entry.seal(key, &mut scratch, &mut out).unwrap();
    out[..length].to_vec()
}

/// The valid journal: one entry of every kind, a lease transfer, and one
/// entry by the next writer.
fn valid() -> Vec<(&'static str, Vec<u8>)> {
    let b = Signer::public_key(&writer_b());
    let bodies: [(&str, Body<'_>, bool); 9] = [
        (
            "schema-declaration",
            Body::SchemaDeclaration { model: 1 },
            false,
        ),
        ("message", Body::Message(CONTENT), false),
        (
            "action-intent",
            Body::ActionIntent {
                key: KEY,
                class: EffectClass::Idempotent,
                call: CONTENT,
            },
            false,
        ),
        (
            "action-result",
            Body::ActionResult {
                key: KEY,
                intent: 2,
                // Filled in below with the hash of entry 2.
                intent_digest: Digest([0; 32]),
                result: CONTENT,
            },
            false,
        ),
        ("memory-fact", Body::MemoryFact(CONTENT), false),
        ("grant", Body::Grant(CONTENT), false),
        (
            "checkpoint",
            Body::Checkpoint {
                state: Digest([0x5a; 32]),
            },
            false,
        ),
        (
            "lease-transfer",
            Body::LeaseTransfer {
                to: b,
                epoch: SECOND_EPOCH,
            },
            false,
        ),
        ("message-by-next-writer", Body::Message(CONTENT), true),
    ];

    let mut position = genesis();
    let mut vectors = Vec::new();
    for (name, body, by_b) in bodies {
        let body = match body {
            Body::ActionResult {
                key,
                intent,
                result,
                ..
            } => Body::ActionResult {
                key,
                intent,
                // The intent is the entry just before the result.
                intent_digest: position.prev,
                result,
            },
            other => other,
        };
        let entry = Entry {
            header: Header {
                journal: position.journal,
                seq: position.seq,
                prev: position.prev,
                epoch: position.epoch,
                at: at(position.seq),
            },
            body,
        };
        let key = if by_b { writer_b() } else { writer_a() };
        let bytes = seal(&entry, &key);
        position.accept(&bytes).unwrap();
        vectors.push((name, bytes));
    }
    vectors
}

/// The position after the first `count` entries of the valid journal.
fn position_after(count: usize) -> Position {
    let mut position = genesis();
    for (_, bytes) in valid().iter().take(count) {
        position.accept(bytes).unwrap();
    }
    position
}

/// A certificate signed by `key`.
fn certificate(certificate: &Certificate, key: &SigningKey) -> Vec<u8> {
    let mut scratch = [0u8; 256];
    let mut out = [0u8; 512];
    let length = certificate.seal(key, &mut scratch, &mut out).unwrap();
    out[..length].to_vec()
}

/// The certificate the authority issues to continue the journal at
/// `position` with `writer` in `epoch`.
fn certificate_at(
    position: &Position,
    writer: &SigningKey,
    epoch: u64,
    reason: Reason,
) -> Certificate {
    Certificate {
        journal: position.journal,
        seq: position.seq,
        prev: position.prev,
        epoch,
        writer: Signer::public_key(writer),
        reason,
    }
}

/// The entry at `position` with `body`, in `epoch`.
fn entry_at<'a>(position: &Position, epoch: u64, body: Body<'a>) -> Entry<'a> {
    Entry {
        header: Header {
            journal: position.journal,
            seq: position.seq,
            prev: position.prev,
            epoch,
            at: at(position.seq),
        },
        body,
    }
}

/// The continuation of the valid journal with certified transfers: the
/// second writer hands over to the first, aborts, writes, and the first
/// writer takes over.
fn certified() -> Vec<(&'static str, Vec<u8>)> {
    let a = writer_a();
    let b = writer_b();
    let mut position = position_after(9);
    let mut vectors = Vec::new();
    let mut push = |name, bytes: Vec<u8>, position: &mut Position| {
        position.accept(&bytes).unwrap();
        vectors.push((name, bytes));
    };

    let handover = Body::LeaseTransfer {
        to: Signer::public_key(&a),
        epoch: 3,
    };
    let bytes = seal(&entry_at(&position, SECOND_EPOCH, handover), &b);
    push("handover", bytes, &mut position);

    let abort = certificate(
        &certificate_at(&position, &b, 4, Reason::Abort),
        &authority(),
    );
    let body = Body::CertifiedTransfer {
        to: Signer::public_key(&b),
        epoch: 4,
        certificate: &abort,
    };
    let bytes = seal(&entry_at(&position, 4, body), &b);
    push("abort", bytes, &mut position);

    let bytes = seal(&entry_at(&position, 4, Body::Message(CONTENT)), &b);
    push("message-after-abort", bytes, &mut position);

    let takeover = certificate(
        &certificate_at(&position, &a, 5, Reason::Takeover),
        &authority(),
    );
    let body = Body::CertifiedTransfer {
        to: Signer::public_key(&a),
        epoch: 5,
        certificate: &takeover,
    };
    let bytes = seal(&entry_at(&position, 5, body), &a);
    push("takeover", bytes, &mut position);

    let bytes = seal(&entry_at(&position, 5, Body::Message(CONTENT)), &a);
    push("message-after-takeover", bytes, &mut position);

    // A takeover that certifies the same writer again, in a later epoch.
    let again = certificate(
        &certificate_at(&position, &a, 6, Reason::Takeover),
        &authority(),
    );
    let body = Body::CertifiedTransfer {
        to: Signer::public_key(&a),
        epoch: 6,
        certificate: &again,
    };
    let bytes = seal(&entry_at(&position, 6, body), &a);
    push("takeover-by-the-same-writer", bytes, &mut position);

    vectors
}

/// Signs any payload under any context, without the checks of the library,
/// to build objects that it refuses to produce.
fn sign_raw(key: &SigningKey, context: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut protected = vec![0xa2, 0x01, 0x27, 0x04, 0x58, 0x20];
    protected.extend_from_slice(key.verifying_key().as_bytes());

    let mut buffer = [0u8; 1024];
    let mut e = Encoder::new(&mut buffer);
    e.array(4).unwrap();
    e.str("Signature1").unwrap();
    e.bytes(&protected).unwrap();
    e.bytes(context).unwrap();
    e.bytes(payload).unwrap();
    let signature = ed25519_dalek::Signer::sign(key, e.finish());

    let mut buffer = [0u8; 1024];
    let mut e = Encoder::new(&mut buffer);
    e.array(4).unwrap();
    e.bytes(&protected).unwrap();
    e.map(0).unwrap();
    e.bytes(payload).unwrap();
    e.bytes(&signature.to_bytes()).unwrap();
    e.finish().to_vec()
}

/// Encodes the payload of an entry by hand. `write_body` writes the value of
/// field 7.
fn payload(
    position: &Position,
    epoch: u64,
    kind: u64,
    write_body: impl FnOnce(&mut Encoder<'_>) -> Result<(), cbor::Error>,
) -> Vec<u8> {
    let mut buffer = [0u8; 1024];
    let mut e = Encoder::new(&mut buffer);
    e.map(8).unwrap();
    e.u64(0).unwrap();
    e.u64(entry::FORMAT_VERSION).unwrap();
    e.u64(1).unwrap();
    e.bytes(&position.journal.0).unwrap();
    e.u64(2).unwrap();
    e.u64(position.seq).unwrap();
    e.u64(3).unwrap();
    e.bytes(&position.prev.0).unwrap();
    e.u64(4).unwrap();
    e.u64(epoch).unwrap();
    e.u64(5).unwrap();
    e.u64(at(position.seq).0).unwrap();
    e.u64(6).unwrap();
    e.u64(kind).unwrap();
    e.u64(7).unwrap();
    write_body(&mut e).unwrap();
    e.finish().to_vec()
}

/// Adds the order of the Ed25519 group to the `S` half of a signature,
/// which gives a second encoding of the same signature that a verifier must
/// reject.
fn add_group_order(s: &mut [u8]) {
    const ORDER: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    let mut carry = 0u16;
    for (byte, order) in s.iter_mut().zip(ORDER) {
        let sum = u16::from(*byte) + u16::from(order) + carry;
        *byte = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "S plus the group order fits 256 bits");
}

/// An invalid vector: the bytes, the number of valid entries that precede
/// them, and the reason for which they must be rejected.
struct Invalid {
    name: &'static str,
    after: usize,
    reason: &'static str,
    bytes: Vec<u8>,
}

fn invalid() -> Vec<Invalid> {
    let valid = valid();
    let a = writer_a();
    let b = writer_b();
    let at_1 = position_after(1);
    let message = Kind::Message.code();
    let mut vectors = Vec::new();
    let mut add = |name, after, reason, bytes| {
        vectors.push(Invalid {
            name,
            after,
            reason,
            bytes,
        })
    };

    // Tampering with a validly signed entry.
    let mut bytes = valid[1].1.clone();
    bytes[60] ^= 0x01;
    add("tampered-payload", 1, "signature", bytes);

    let mut bytes = valid[1].1.clone();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    add("tampered-signature", 1, "signature", bytes);

    let mut bytes = valid[1].1.clone();
    let length = bytes.len();
    add_group_order(&mut bytes[length - 32..]);
    add("non-canonical-s", 1, "signature", bytes);

    // Validly signed entries in the wrong place.
    add("reordered", 1, "sequence", valid[2].1.clone());
    add("repeated", 1, "sequence", valid[0].1.clone());
    add("missing-predecessor", 3, "sequence", valid[4].1.clone());

    let other_history = Entry {
        header: Header {
            journal: agent(),
            seq: 1,
            prev: Digest([0x70; 32]),
            epoch: FIRST_EPOCH,
            at: at(1),
        },
        body: Body::Message(CONTENT),
    };
    add("other-history", 1, "link", seal(&other_history, &a));

    let other_journal = Entry {
        header: Header {
            journal: AgentId([0xbb; 32]),
            seq: 1,
            prev: at_1.prev,
            epoch: FIRST_EPOCH,
            at: at(1),
        },
        body: Body::Message(CONTENT),
    };
    add("other-journal", 1, "journal", seal(&other_journal, &a));

    // Entries by the wrong writer or in the wrong epoch.
    let entry_1 = |epoch| Entry {
        header: Header {
            journal: agent(),
            seq: 1,
            prev: at_1.prev,
            epoch,
            at: at(1),
        },
        body: Body::Message(CONTENT),
    };
    add("wrong-writer", 1, "signer", seal(&entry_1(FIRST_EPOCH), &b));
    add("wrong-epoch", 1, "epoch", seal(&entry_1(SECOND_EPOCH), &a));

    let at_8 = position_after(8);
    for (name, epoch) in [
        ("previous-writer-after-transfer", FIRST_EPOCH),
        ("previous-writer-in-new-epoch", SECOND_EPOCH),
    ] {
        let stale = Entry {
            header: Header {
                journal: agent(),
                seq: 8,
                prev: at_8.prev,
                epoch,
                at: at(8),
            },
            body: Body::Message(CONTENT),
        };
        add(name, 8, "signer", seal(&stale, &a));
    }

    // Correct signatures over payloads that are not deterministic CBOR.
    let good = payload(&at_1, FIRST_EPOCH, message, |e| e.raw(CONTENT));

    // seq 1 written as 0x18 0x01 instead of 0x01.
    let seq_at = good
        .windows(2)
        .position(|pair| pair == [0x02, 0x01])
        .unwrap()
        + 1;
    let mut non_shortest = good.clone();
    non_shortest.splice(seq_at..=seq_at, [0x18, 0x01]);
    add(
        "non-shortest-integer",
        1,
        "encoding",
        sign_raw(&a, CONTEXT_JOURNAL_ENTRY, &non_shortest),
    );

    // Fields 0 and 1 in the order 1, 0.
    let mut unsorted = vec![good[0]];
    unsorted.extend_from_slice(&good[3..38]);
    unsorted.extend_from_slice(&good[1..3]);
    unsorted.extend_from_slice(&good[38..]);
    add(
        "unsorted-keys",
        1,
        "encoding",
        sign_raw(&a, CONTEXT_JOURNAL_ENTRY, &unsorted),
    );

    // Content that is a floating-point value.
    let float = payload(&at_1, FIRST_EPOCH, message, |e| e.raw(&[0xf9, 0x3c, 0x00]));
    add(
        "float-content",
        1,
        "encoding",
        sign_raw(&a, CONTEXT_JOURNAL_ENTRY, &float),
    );

    // Content of indefinite length.
    let indefinite = payload(&at_1, FIRST_EPOCH, message, |e| e.raw(&[0x9f, 0x00, 0xff]));
    add(
        "indefinite-length-content",
        1,
        "encoding",
        sign_raw(&a, CONTEXT_JOURNAL_ENTRY, &indefinite),
    );

    // Correct signatures over payloads outside the closed schema.
    let unknown_kind = payload(&at_1, FIRST_EPOCH, 8, |e| e.raw(CONTENT));
    add(
        "unknown-kind",
        1,
        "schema",
        sign_raw(&a, CONTEXT_JOURNAL_ENTRY, &unknown_kind),
    );

    let intent = Kind::ActionIntent.code();
    let no_key = payload(&at_1, FIRST_EPOCH, intent, |e| {
        e.map(2)?;
        e.u64(1)?;
        e.u64(1)?;
        e.u64(2)?;
        e.raw(CONTENT)
    });
    add(
        "intent-without-idempotency-key",
        1,
        "schema",
        sign_raw(&a, CONTEXT_JOURNAL_ENTRY, &no_key),
    );

    let no_class = payload(&at_1, FIRST_EPOCH, intent, |e| {
        e.map(2)?;
        e.u64(0)?;
        e.bytes(&KEY.0)?;
        e.u64(2)?;
        e.raw(CONTENT)
    });
    add(
        "intent-without-effect-class",
        1,
        "schema",
        sign_raw(&a, CONTEXT_JOURNAL_ENTRY, &no_class),
    );

    let unknown_class = payload(&at_1, FIRST_EPOCH, intent, |e| {
        e.map(3)?;
        e.u64(0)?;
        e.bytes(&KEY.0)?;
        e.u64(1)?;
        e.u64(4)?;
        e.u64(2)?;
        e.raw(CONTENT)
    });
    add(
        "intent-with-unknown-effect-class",
        1,
        "schema",
        sign_raw(&a, CONTEXT_JOURNAL_ENTRY, &unknown_class),
    );

    // A valid entry signed under another context label.
    add(
        "other-context",
        1,
        "signature",
        sign_raw(&a, b"pas.something.else.v0", &good),
    );

    // Envelopes outside the profile.
    let mut tagged = vec![0xd2];
    tagged.extend_from_slice(&valid[1].1);
    add("tagged-envelope", 1, "envelope", tagged);

    let mut trailing = valid[1].1.clone();
    trailing.push(0x00);
    add("trailing-byte", 1, "envelope", trailing);

    // A lease transfer to a key that cannot verify a signature.
    let at_7 = position_after(7);
    let to_small_order = payload(&at_7, FIRST_EPOCH, Kind::LeaseTransfer.code(), |e| {
        e.map(2)?;
        e.u64(0)?;
        e.bytes(&SMALL_ORDER_KEY)?;
        e.u64(1)?;
        e.u64(SECOND_EPOCH)
    });
    add(
        "transfer-to-invalid-key",
        7,
        "schema",
        sign_raw(&a, CONTEXT_JOURNAL_ENTRY, &to_small_order),
    );

    // Certified transfers at the end of the valid journal, where the second
    // writer writes in epoch 2. Each is signed by the first writer, whom
    // its certificate names, except where stated.
    let at_9 = position_after(9);
    let certified = |certificate: &[u8], to: &SigningKey, epoch: u64, signer: &SigningKey| {
        let body = Body::CertifiedTransfer {
            to: Signer::public_key(to),
            epoch,
            certificate,
        };
        seal(&entry_at(&at_9, epoch, body), signer)
    };
    let good = certificate_at(&at_9, &a, 3, Reason::Takeover);

    let other_authority = certificate(&good, &SigningKey::from_bytes(&[0x0a; 32]));
    add(
        "certificate-of-another-authority",
        9,
        "certificate",
        certified(&other_authority, &a, 3, &a),
    );

    let mut payload = [0u8; 256];
    let length = good.encode(&mut payload).unwrap();
    let other_context = sign_raw(&authority(), CONTEXT_JOURNAL_ENTRY, &payload[..length]);
    add(
        "certificate-under-another-context",
        9,
        "certificate",
        certified(&other_context, &a, 3, &a),
    );

    let other_journal = Certificate {
        journal: AgentId([0xbb; 32]),
        ..good
    };
    add(
        "certificate-for-another-journal",
        9,
        "certificate",
        certified(&certificate(&other_journal, &authority()), &a, 3, &a),
    );

    let earlier_point = Certificate {
        seq: 8,
        prev: position_after(8).prev,
        ..good
    };
    add(
        "certificate-for-an-earlier-point",
        9,
        "certificate",
        certified(&certificate(&earlier_point, &authority()), &a, 3, &a),
    );

    let same_epoch = Certificate {
        epoch: SECOND_EPOCH,
        ..good
    };
    add(
        "certificate-to-the-current-epoch",
        9,
        "epoch",
        certified(
            &certificate(&same_epoch, &authority()),
            &a,
            SECOND_EPOCH,
            &a,
        ),
    );

    let good_bytes = certificate(&good, &authority());
    add(
        "certified-transfer-to-another-writer",
        9,
        "certificate",
        certified(&good_bytes, &b, 3, &a),
    );
    add(
        "certified-transfer-by-another-writer",
        9,
        "signer",
        certified(&good_bytes, &a, 3, &b),
    );

    vectors
}

/// The reason, as named in the vector files, for which an entry was
/// rejected.
fn reason(error: &chain::Error) -> &'static str {
    use entry::Error as E;
    use envelope::Error as V;
    match error {
        chain::Error::TooLarge => "size",
        chain::Error::WrongJournal => "journal",
        chain::Error::OutOfSequence { .. } => "sequence",
        chain::Error::BrokenLink => "link",
        chain::Error::WrongEpoch { .. } => "epoch",
        chain::Error::SequenceExhausted => "sequence",
        chain::Error::NoAuthority
        | chain::Error::Certificate(_)
        | chain::Error::CertificateMismatch => "certificate",
        chain::Error::StaleCertificate => "epoch",
        chain::Error::Entry(E::Envelope(V::BadSignature)) => "signature",
        chain::Error::Entry(E::Envelope(V::WrongSigner | V::InvalidKey)) => "signer",
        chain::Error::Entry(E::Envelope(V::Payload(_)) | E::Encoding(_) | E::Content(_)) => {
            "encoding"
        }
        chain::Error::Entry(E::Envelope(_)) => "envelope",
        chain::Error::Entry(_) => "schema",
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    })
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

fn valid_file() -> String {
    let mut text = String::from(
        "# PAS journal test vectors: a valid journal.\n\
         # One signed entry per line, in order: <name> <signed bytes in hexadecimal>.\n\
         # Genesis position, encoding and keys: see README.md in this directory.\n",
    );
    for (name, bytes) in valid() {
        writeln!(text, "{name} {}", hex(&bytes)).unwrap();
    }
    text
}

fn certified_file() -> String {
    let mut text = String::from(
        "# PAS journal test vectors: certified transfers.\n\
         # The entries that follow the entries of valid.txt, one per line, in order:\n\
         # <name> <signed bytes in hexadecimal>.\n\
         # Genesis position, authority key and certificates: see README.md in this directory.\n",
    );
    for (name, bytes) in certified() {
        writeln!(text, "{name} {}", hex(&bytes)).unwrap();
    }
    text
}

fn invalid_file() -> String {
    let mut text = String::from(
        "# PAS journal test vectors: entries that must be rejected.\n\
         # <name> <after> <reason> <signed bytes in hexadecimal>\n\
         # Each entry is presented after the first <after> entries of valid.txt.\n\
         # Reasons are explained in README.md in this directory.\n",
    );
    for vector in invalid() {
        writeln!(
            text,
            "{} {} {} {}",
            vector.name,
            vector.after,
            vector.reason,
            hex(&vector.bytes)
        )
        .unwrap();
    }
    text
}

fn jsonl_file() -> String {
    let mut out = Vec::new();
    let mut position = genesis();
    for (_, bytes) in valid() {
        let sealed = position.accept(&bytes).unwrap();
        write_entry(&mut out, &sealed).unwrap();
    }
    String::from_utf8(out).unwrap()
}

fn directory() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../specification/vectors/journal")
}

/// Compares a generated file with the one in the repository, or writes it
/// when `PAS_WRITE_VECTORS` is set.
fn published(name: &str, generated: &str) -> String {
    let path = directory().join(name);
    if std::env::var_os("PAS_WRITE_VECTORS").is_some() {
        std::fs::create_dir_all(directory()).unwrap();
        std::fs::write(&path, generated).unwrap();
    }
    let stored = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    assert_eq!(
        stored, generated,
        "{name} differs from what this implementation generates"
    );
    stored
}

fn data_lines(text: &str) -> impl Iterator<Item = Vec<&str>> {
    text.lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| line.split(' ').collect())
}

#[test]
fn the_valid_journal_is_reproduced_and_verifies() {
    let stored = published("valid.txt", &valid_file());

    // Verify from the bytes in the file, not from the generator.
    let mut position = genesis();
    let mut kinds = Vec::new();
    for fields in data_lines(&stored) {
        let [_, bytes] = fields.as_slice() else {
            panic!("malformed line");
        };
        let bytes = unhex(bytes);
        let sealed = position.accept(&bytes).unwrap();
        kinds.push(sealed.entry.kind());
    }
    assert_eq!(position.seq, 9);
    assert_eq!(position.epoch, SECOND_EPOCH);
    assert_eq!(position.writer, Signer::public_key(&writer_b()));
    for kind in Kind::ALL {
        assert!(kinds.contains(&kind), "no vector for {kind:?}");
    }
}

#[test]
fn the_certified_continuation_is_reproduced_and_verifies() {
    let stored = published("certified.txt", &certified_file());

    let mut position = position_after(9);
    let mut writers = Vec::new();
    for fields in data_lines(&stored) {
        let [_, bytes] = fields.as_slice() else {
            panic!("malformed line");
        };
        let bytes = unhex(bytes);
        let sealed = position.accept(&bytes).unwrap();
        writers.push((sealed.writer, sealed.entry.header.epoch));
    }
    let a = Signer::public_key(&writer_a());
    let b = Signer::public_key(&writer_b());
    // The handover is signed in epoch 2; the abort and the takeover are
    // signed by the writers they certify, in the epochs they move to. Epoch
    // 3, to which the handover moved, is never written in.
    assert_eq!(writers, [(b, 2), (b, 4), (b, 4), (a, 5), (a, 5), (a, 6)]);
    assert_eq!(position.seq, 15);
    assert_eq!((position.writer, position.epoch), (a, 6));

    // Without the authority key, the abort is not accepted.
    let mut position = position_after(9);
    position.authority = None;
    let lines: Vec<_> = data_lines(&stored).collect();
    position.accept(&unhex(lines[0][1])).unwrap();
    assert_eq!(
        position.accept(&unhex(lines[1][1])),
        Err(chain::Error::NoAuthority)
    );
}

#[test]
fn every_invalid_vector_is_rejected_for_its_stated_reason() {
    let stored = published("invalid.txt", &invalid_file());

    let mut count = 0;
    for fields in data_lines(&stored) {
        let [name, after, expected, bytes] = fields.as_slice() else {
            panic!("malformed line");
        };
        let mut position = position_after(after.parse().unwrap());
        let before = position;
        match position.accept(&unhex(bytes)) {
            Ok(_) => panic!("{name} was accepted"),
            Err(error) => assert_eq!(reason(&error), *expected, "{name}: {error:?}"),
        }
        assert_eq!(position, before, "{name} moved the position");
        count += 1;
    }
    assert!(count >= 3);

    // The three classes the vectors must cover.
    for name in ["tampered-payload", "reordered", "non-shortest-integer"] {
        assert!(data_lines(&stored).any(|fields| fields[0] == name));
    }
}

#[test]
fn the_readable_export_is_reproduced() {
    let stored = published("valid.jsonl", &jsonl_file());
    assert_eq!(stored.lines().count(), 9);
    for line in stored.lines() {
        assert!(line.starts_with("{\"seq\":") && line.ends_with("}}"));
    }
    assert!(stored.contains("\"kind\":\"action_intent\""));
    assert!(stored.contains("\"class\":\"idempotent\""));
    assert!(stored.contains("\"content\":{\"0\":\"hello\"}"));
}

/// The vectors of lease transfers fail for the specific rule they are named
/// after.
#[test]
fn the_transfer_vectors_break_the_rule_they_name() {
    use certificate::Error as C;
    use chain::Error as H;
    use envelope::Error as V;
    let expected = [
        (
            "transfer-to-invalid-key",
            H::Entry(entry::Error::InvalidWriter),
        ),
        (
            "certificate-of-another-authority",
            H::Certificate(C::Envelope(V::WrongSigner)),
        ),
        (
            "certificate-under-another-context",
            H::Certificate(C::Envelope(V::BadSignature)),
        ),
        ("certificate-for-another-journal", H::CertificateMismatch),
        ("certificate-for-an-earlier-point", H::CertificateMismatch),
        ("certificate-to-the-current-epoch", H::StaleCertificate),
        (
            "certified-transfer-to-another-writer",
            H::CertificateMismatch,
        ),
        (
            "certified-transfer-by-another-writer",
            H::Entry(entry::Error::Envelope(V::WrongSigner)),
        ),
    ];
    let vectors = invalid();
    for (name, error) in expected {
        let vector = vectors.iter().find(|vector| vector.name == name).unwrap();
        assert_eq!(
            position_after(vector.after)
                .accept(&vector.bytes)
                .map(|_| ()),
            Err(error),
            "{name}"
        );
    }
}

/// The encoding vectors fail for the specific rule they are named after,
/// not for some other defect of the hand-built bytes.
#[test]
fn the_encoding_vectors_break_the_rule_they_name() {
    use entry::Error as E;
    use envelope::Error as V;
    let expected = [
        ("non-shortest-integer", cbor::Error::NonShortest),
        ("unsorted-keys", cbor::Error::KeyOrder),
        ("float-content", cbor::Error::Float),
        ("indefinite-length-content", cbor::Error::Indefinite),
    ];
    let vectors = invalid();
    for (name, rule) in expected {
        let vector = vectors.iter().find(|vector| vector.name == name).unwrap();
        assert_eq!(
            position_after(vector.after).accept(&vector.bytes),
            Err(chain::Error::Entry(E::Envelope(V::Payload(rule)))),
            "{name}"
        );
    }
}
