//! Journal entries: every kind round-trips, and the closed schema rejects
//! what it does not define.

use ed25519_dalek::SigningKey;
use pas_journal::cbor::{self, Encoder};
use pas_journal::entry::{Body, Entry, Error, FORMAT_VERSION, GENESIS_PREV, Header, Kind};
use pas_journal::envelope::{self, Signer, signed_len};
use pas_model::{AgentId, Digest, EffectClass, IdempotencyKey, Timestamp};

/// Content as the state model would provide it: `{0: "hello"}`.
const CONTENT: &[u8] = &[0xa1, 0x00, 0x65, b'h', b'e', b'l', b'l', b'o'];

const KEY: IdempotencyKey = IdempotencyKey([0x1d; 16]);

fn header(seq: u64) -> Header {
    Header {
        journal: AgentId([0xa9; 32]),
        seq,
        prev: if seq == 0 {
            GENESIS_PREV
        } else {
            Digest([0x70; 32])
        },
        epoch: 3,
        at: Timestamp(1_800_000_000_000),
    }
}

/// One body of each kind.
fn bodies() -> [Body<'static>; 8] {
    [
        Body::Message(CONTENT),
        Body::ActionIntent {
            key: KEY,
            class: EffectClass::Idempotent,
            call: CONTENT,
        },
        Body::ActionResult {
            key: KEY,
            intent: 4,
            intent_digest: Digest([0x1e; 32]),
            result: CONTENT,
        },
        Body::MemoryFact(CONTENT),
        Body::Grant(CONTENT),
        Body::LeaseTransfer {
            to: [0x22; 32],
            epoch: 4,
        },
        Body::Checkpoint {
            state: Digest([0x5a; 32]),
        },
        Body::SchemaDeclaration { model: 1 },
    ]
}

fn encode(entry: &Entry<'_>) -> Vec<u8> {
    let mut buffer = [0u8; 512];
    let length = entry.encode(&mut buffer).unwrap();
    buffer[..length].to_vec()
}

/// Encodes a payload by hand, to build what `Entry::encode` refuses to.
fn raw(write: impl FnOnce(&mut Encoder<'_>) -> Result<(), cbor::Error>) -> Vec<u8> {
    let mut buffer = [0u8; 512];
    let mut e = Encoder::new(&mut buffer);
    write(&mut e).unwrap();
    e.finish().to_vec()
}

/// Writes the seven header fields of an entry with `count` fields in total,
/// up to and including the key of the body.
fn raw_header(e: &mut Encoder<'_>, count: u64, seq: u64, kind: u64) -> Result<(), cbor::Error> {
    e.map(count)?;
    e.u64(0)?;
    e.u64(FORMAT_VERSION)?;
    e.u64(1)?;
    e.bytes(&[0xa9; 32])?;
    e.u64(2)?;
    e.u64(seq)?;
    e.u64(3)?;
    e.bytes(&[0x70; 32])?;
    e.u64(4)?;
    e.u64(3)?;
    e.u64(5)?;
    e.u64(0)?;
    e.u64(6)?;
    e.u64(kind)?;
    e.u64(7)
}

#[test]
fn every_kind_round_trips() {
    let bodies = bodies();
    assert_eq!(bodies.map(|body| body.kind()), Kind::ALL);
    for body in bodies {
        let entry = Entry {
            header: header(9),
            body,
        };
        let bytes = encode(&entry);
        assert_eq!(cbor::validate(&bytes), Ok(()), "{:?}", entry.kind());
        let decoded = Entry::decode(&bytes).unwrap();
        assert_eq!(decoded, entry);
        assert_eq!(decoded.kind(), body.kind());
        // One value, one encoding.
        assert_eq!(encode(&decoded), bytes);
    }
}

#[test]
fn kind_codes_are_stable() {
    for (code, kind) in Kind::ALL.into_iter().enumerate() {
        assert_eq!(kind.code(), code as u64);
        assert_eq!(Kind::from_code(code as u64), Some(kind));
    }
    assert_eq!(Kind::from_code(8), None);
}

#[test]
fn an_unknown_kind_is_rejected() {
    let bytes = raw(|e| {
        raw_header(e, 8, 9, 8)?;
        e.raw(CONTENT)
    });
    assert_eq!(Entry::decode(&bytes), Err(Error::UnknownKind(8)));
}

#[test]
fn an_intent_without_an_idempotency_key_is_rejected() {
    // {1: class, 2: call}
    let bytes = raw(|e| {
        raw_header(e, 8, 9, Kind::ActionIntent.code())?;
        e.map(2)?;
        e.u64(1)?;
        e.u64(1)?;
        e.u64(2)?;
        e.raw(CONTENT)
    });
    assert_eq!(Entry::decode(&bytes), Err(Error::Fields));

    // The key is present but is not 16 bytes long.
    let bytes = raw(|e| {
        raw_header(e, 8, 9, Kind::ActionIntent.code())?;
        e.map(3)?;
        e.u64(0)?;
        e.bytes(&[0x1d; 15])?;
        e.u64(1)?;
        e.u64(1)?;
        e.u64(2)?;
        e.raw(CONTENT)
    });
    assert_eq!(
        Entry::decode(&bytes),
        Err(Error::Encoding(cbor::Error::UnexpectedType))
    );

    // The key is null.
    let bytes = raw(|e| {
        raw_header(e, 8, 9, Kind::ActionIntent.code())?;
        e.map(3)?;
        e.u64(0)?;
        e.null()?;
        e.u64(1)?;
        e.u64(1)?;
        e.u64(2)?;
        e.raw(CONTENT)
    });
    assert_eq!(
        Entry::decode(&bytes),
        Err(Error::Encoding(cbor::Error::UnexpectedType))
    );
}

#[test]
fn an_intent_without_an_effect_class_is_rejected() {
    // {0: key, 2: call}
    let bytes = raw(|e| {
        raw_header(e, 8, 9, Kind::ActionIntent.code())?;
        e.map(2)?;
        e.u64(0)?;
        e.bytes(&KEY.0)?;
        e.u64(2)?;
        e.raw(CONTENT)
    });
    assert_eq!(Entry::decode(&bytes), Err(Error::Fields));

    // A class that is not defined.
    for class in [4u64, 255, 256, u64::MAX] {
        let bytes = raw(|e| {
            raw_header(e, 8, 9, Kind::ActionIntent.code())?;
            e.map(3)?;
            e.u64(0)?;
            e.bytes(&KEY.0)?;
            e.u64(1)?;
            e.u64(class)?;
            e.u64(2)?;
            e.raw(CONTENT)
        });
        assert_eq!(Entry::decode(&bytes), Err(Error::UnknownEffectClass(class)));
    }
}

#[test]
fn every_effect_class_round_trips() {
    for class in [
        EffectClass::PureRead,
        EffectClass::Idempotent,
        EffectClass::Compensable,
        EffectClass::AtMostOnce,
    ] {
        let entry = Entry {
            header: header(1),
            body: Body::ActionIntent {
                key: KEY,
                class,
                call: CONTENT,
            },
        };
        assert_eq!(Entry::decode(&encode(&entry)), Ok(entry));
    }
}

#[test]
fn an_additional_field_is_rejected() {
    // A ninth field in the entry.
    let bytes = raw(|e| {
        raw_header(e, 9, 9, Kind::Message.code())?;
        e.raw(CONTENT)?;
        e.u64(8)?;
        e.u64(0)
    });
    assert_eq!(Entry::decode(&bytes), Err(Error::Fields));

    // A second field in a checkpoint.
    let bytes = raw(|e| {
        raw_header(e, 8, 9, Kind::Checkpoint.code())?;
        e.map(2)?;
        e.u64(0)?;
        e.bytes(&[0x5a; 32])?;
        e.u64(1)?;
        e.u64(0)
    });
    assert_eq!(Entry::decode(&bytes), Err(Error::Fields));

    // A text key in place of an integer key.
    let bytes = raw(|e| {
        raw_header(e, 8, 9, Kind::SchemaDeclaration.code())?;
        e.map(1)?;
        e.str("model")?;
        e.u64(1)
    });
    assert_eq!(Entry::decode(&bytes), Err(Error::Fields));
}

#[test]
fn a_missing_field_is_rejected() {
    // Seven fields: no body.
    let bytes = raw(|e| {
        e.map(7)?;
        e.u64(0)?;
        e.u64(FORMAT_VERSION)?;
        e.u64(1)?;
        e.bytes(&[0xa9; 32])?;
        e.u64(2)?;
        e.u64(9)?;
        e.u64(3)?;
        e.bytes(&[0x70; 32])?;
        e.u64(4)?;
        e.u64(3)?;
        e.u64(5)?;
        e.u64(0)?;
        e.u64(6)?;
        e.u64(0)
    });
    assert_eq!(Entry::decode(&bytes), Err(Error::Fields));

    // Eight fields, but key 1 (journal) is replaced by key 8.
    let bytes = raw(|e| {
        e.map(8)?;
        e.u64(0)?;
        e.u64(FORMAT_VERSION)?;
        e.u64(2)?;
        e.u64(9)
    });
    assert_eq!(
        Entry::decode(&bytes),
        Err(Error::Encoding(cbor::Error::Truncated))
    );
}

#[test]
fn another_format_version_is_rejected() {
    let bytes = raw(|e| {
        e.map(8)?;
        e.u64(0)?;
        e.u64(1)?;
        e.u64(1)?;
        e.bytes(&[0xa9; 32])?;
        e.u64(2)?;
        e.u64(9)?;
        e.u64(3)?;
        e.bytes(&[0x70; 32])?;
        e.u64(4)?;
        e.u64(3)?;
        e.u64(5)?;
        e.u64(0)?;
        e.u64(6)?;
        e.u64(0)?;
        e.u64(7)?;
        e.raw(CONTENT)
    });
    assert_eq!(Entry::decode(&bytes), Err(Error::Version(1)));
}

#[test]
fn a_non_deterministic_payload_is_rejected() {
    let entry = Entry {
        header: header(9),
        body: Body::Message(CONTENT),
    };
    let mut bytes = encode(&entry);
    // Trailing bytes.
    bytes.push(0x00);
    assert_eq!(
        Entry::decode(&bytes),
        Err(Error::Encoding(cbor::Error::TrailingBytes))
    );
    // Content with unsorted keys, inside an otherwise valid entry.
    let bytes = raw(|e| {
        raw_header(e, 8, 9, Kind::Message.code())?;
        e.raw(&[0xa2, 0x01, 0x00, 0x00, 0x00])
    });
    assert_eq!(
        Entry::decode(&bytes),
        Err(Error::Encoding(cbor::Error::KeyOrder))
    );
}

#[test]
fn content_that_is_not_one_deterministic_item_is_not_encoded() {
    let mut buffer = [0u8; 512];
    for content in [
        &[][..],
        &[0x00, 0x00],
        &[0xa2, 0x01, 0x00, 0x00, 0x00],
        &[0xf9, 0, 0],
    ] {
        for body in [
            Body::Message(content),
            Body::MemoryFact(content),
            Body::Grant(content),
            Body::ActionIntent {
                key: KEY,
                class: EffectClass::PureRead,
                call: content,
            },
            Body::ActionResult {
                key: KEY,
                intent: 0,
                intent_digest: Digest([0x1e; 32]),
                result: content,
            },
        ] {
            let entry = Entry {
                header: header(9),
                body,
            };
            assert!(
                matches!(entry.encode(&mut buffer), Err(Error::Content(_))),
                "{content:02x?} in {:?}",
                body.kind()
            );
        }
    }
}

#[test]
fn the_first_entry_and_only_the_first_has_no_prev() {
    let mut buffer = [0u8; 512];

    let mut first = Entry {
        header: header(0),
        body: Body::SchemaDeclaration { model: 1 },
    };
    assert!(first.encode(&mut buffer).is_ok());
    first.header.prev = Digest([0x70; 32]);
    assert_eq!(first.encode(&mut buffer), Err(Error::Genesis));

    let mut later = Entry {
        header: header(1),
        body: Body::SchemaDeclaration { model: 1 },
    };
    later.header.prev = GENESIS_PREV;
    assert_eq!(later.encode(&mut buffer), Err(Error::Genesis));

    // The same on the decoding side: seq 0 with a prev.
    let bytes = raw(|e| {
        raw_header(e, 8, 0, Kind::Message.code())?;
        e.raw(CONTENT)
    });
    assert_eq!(Entry::decode(&bytes), Err(Error::Genesis));
}

#[test]
fn a_result_must_follow_its_intent() {
    let mut buffer = [0u8; 512];
    for intent in [9, 10, u64::MAX] {
        let entry = Entry {
            header: header(9),
            body: Body::ActionResult {
                key: KEY,
                intent,
                intent_digest: Digest([0x1e; 32]),
                result: CONTENT,
            },
        };
        assert_eq!(entry.encode(&mut buffer), Err(Error::ResultBeforeIntent));
    }
    let bytes = raw(|e| {
        raw_header(e, 8, 9, Kind::ActionResult.code())?;
        e.map(4)?;
        e.u64(0)?;
        e.bytes(&KEY.0)?;
        e.u64(1)?;
        e.u64(9)?;
        e.u64(2)?;
        e.bytes(&[0x1e; 32])?;
        e.u64(3)?;
        e.raw(CONTENT)
    });
    assert_eq!(Entry::decode(&bytes), Err(Error::ResultBeforeIntent));
}

#[test]
fn a_lease_transfer_must_advance_the_epoch() {
    let mut buffer = [0u8; 512];
    for epoch in [0, 2, 3] {
        let entry = Entry {
            header: header(9),
            body: Body::LeaseTransfer {
                to: [0x22; 32],
                epoch,
            },
        };
        assert_eq!(entry.encode(&mut buffer), Err(Error::EpochNotAdvanced));
    }
    let bytes = raw(|e| {
        raw_header(e, 8, 9, Kind::LeaseTransfer.code())?;
        e.map(2)?;
        e.u64(0)?;
        e.bytes(&[0x22; 32])?;
        e.u64(1)?;
        e.u64(3)
    });
    assert_eq!(Entry::decode(&bytes), Err(Error::EpochNotAdvanced));
}

/// A certified transfer is a lease transfer with a third field. It is
/// written in the epoch it moves to, and its next writer, like that of a
/// handover, must be a key that can verify a signature.
#[test]
fn a_certified_transfer_round_trips_and_is_written_in_its_epoch() {
    let certificate: &[u8] = &[0x84, 0x40, 0xa0, 0x40, 0x40];
    let entry = Entry {
        header: header(9),
        body: Body::CertifiedTransfer {
            to: [0x22; 32],
            epoch: 3,
            certificate,
        },
    };
    let bytes = encode(&entry);
    let decoded = Entry::decode(&bytes).unwrap();
    assert_eq!(decoded, entry);
    assert_eq!(decoded.kind(), Kind::LeaseTransfer);

    let mut buffer = [0u8; 512];
    for epoch in [2, 4] {
        let entry = Entry {
            header: header(9),
            body: Body::CertifiedTransfer {
                to: [0x22; 32],
                epoch,
                certificate,
            },
        };
        assert_eq!(entry.encode(&mut buffer), Err(Error::CertifiedEpoch));
    }

    let mut small_order = [0u8; 32];
    small_order[0] = 1;
    for body in [
        Body::LeaseTransfer {
            to: small_order,
            epoch: 4,
        },
        Body::CertifiedTransfer {
            to: small_order,
            epoch: 3,
            certificate,
        },
    ] {
        let entry = Entry {
            header: header(9),
            body,
        };
        assert_eq!(entry.encode(&mut buffer), Err(Error::InvalidWriter));
    }

    // A fourth field is outside the schema.
    let bytes = raw(|e| {
        raw_header(e, 8, 9, Kind::LeaseTransfer.code())?;
        e.map(4)?;
        e.u64(0)?;
        e.bytes(&[0x22; 32])?;
        e.u64(1)?;
        e.u64(3)?;
        e.u64(2)?;
        e.bytes(certificate)?;
        e.u64(3)?;
        e.u64(0)
    });
    assert_eq!(Entry::decode(&bytes), Err(Error::Fields));
}

#[test]
fn a_small_buffer_is_reported() {
    let entry = Entry {
        header: header(9),
        body: Body::Message(CONTENT),
    };
    let length = encode(&entry).len();
    for size in 0..length {
        let mut buffer = vec![0u8; size];
        assert_eq!(entry.encode(&mut buffer), Err(Error::BufferFull));
    }
}

#[test]
fn a_sealed_entry_opens_for_its_writer_only() {
    let writer = SigningKey::from_bytes(&[7u8; 32]);
    let public = Signer::public_key(&writer);
    let entry = Entry {
        header: header(9),
        body: Body::ActionIntent {
            key: KEY,
            class: EffectClass::AtMostOnce,
            call: CONTENT,
        },
    };

    let mut scratch = [0u8; 512];
    let mut out = [0u8; 512];
    let length = entry.seal(&writer, &mut scratch, &mut out).unwrap();
    let bytes = &out[..length];
    assert_eq!(length, signed_len(encode(&entry).len()).unwrap());

    let sealed = Entry::open(bytes, &public).unwrap();
    assert_eq!(sealed.entry, entry);
    assert_eq!(sealed.bytes, bytes);
    assert_eq!(sealed.digest, Digest(envelope::digest(bytes)));

    let other = Signer::public_key(&SigningKey::from_bytes(&[8u8; 32]));
    assert_eq!(
        Entry::open(bytes, &other),
        Err(Error::Envelope(envelope::Error::WrongSigner))
    );
}

/// A payload that is signed correctly under the journal context but is not
/// an entry is rejected after the signature has been verified.
#[test]
fn a_signed_payload_that_is_not_an_entry_is_rejected() {
    let writer = SigningKey::from_bytes(&[7u8; 32]);
    let mut out = [0u8; 512];
    let length =
        envelope::sign(&writer, envelope::CONTEXT_JOURNAL_ENTRY, CONTENT, &mut out).unwrap();
    assert_eq!(
        Entry::open(&out[..length], &Signer::public_key(&writer)),
        Err(Error::Fields)
    );
}

/// An entry signed under another context label is not a journal entry.
#[test]
fn an_entry_signed_under_another_context_is_rejected() {
    let writer = SigningKey::from_bytes(&[7u8; 32]);
    let entry = Entry {
        header: header(9),
        body: Body::Message(CONTENT),
    };
    let payload = encode(&entry);
    let mut out = [0u8; 512];
    let length = envelope::sign(&writer, b"pas.something.else.v0", &payload, &mut out).unwrap();
    assert_eq!(
        Entry::open(&out[..length], &Signer::public_key(&writer)),
        Err(Error::Envelope(envelope::Error::BadSignature))
    );
}

/// The effect class codes of an encoded intent are the ones the state model
/// defines: the model's own codec produces the same integer.
#[test]
fn effect_class_codes_match_the_state_model() {
    for class in [
        EffectClass::PureRead,
        EffectClass::Idempotent,
        EffectClass::Compensable,
        EffectClass::AtMostOnce,
    ] {
        let mut by_model = [0u8; 4];
        minicbor::encode(class, &mut by_model[..]).unwrap();
        let by_model = cbor::Decoder::new(&by_model[..1]).u64().unwrap();

        let entry = Entry {
            header: header(1),
            body: Body::ActionIntent {
                key: KEY,
                class,
                call: CONTENT,
            },
        };
        let bytes = encode(&entry);
        // Walk to field 1 of the body.
        let mut d = cbor::Decoder::new(&bytes);
        assert_eq!(d.map(), Ok(8));
        for _ in 0..7 {
            d.skip().unwrap();
            d.skip().unwrap();
        }
        assert_eq!(d.u64(), Ok(7));
        assert_eq!(d.map(), Ok(3));
        d.skip().unwrap();
        d.skip().unwrap();
        assert_eq!(d.u64(), Ok(1));
        assert_eq!(d.u64(), Ok(by_model), "{class:?}");
    }
}
