//! The schema is closed and its encoding is deterministic: each of these
//! inputs is well-formed CBOR and is rejected.

use pas_model::authority::{Binding, CredentialRef, Grant, GrantId, ToolId};
use pas_model::codec::encode;
use pas_model::{
    Digest, EffectClass, IdempotencyKey, JournalSeq, StrictError, Timestamp, Value, decode_strict,
};

fn grant() -> Grant {
    Grant {
        id: GrantId(7),
        capability: "calendar.write".into(),
        tools: vec![ToolId::new("calendar.event.create")],
        grantor: pas_model::agent::PrincipalId::new("user:ada@example.org"),
        granted_at: JournalSeq(3),
        binding: Binding::Agent,
        credential: CredentialRef {
            issuer: "https://idp.example.org".into(),
            handle: "delegation/1".into(),
        },
        expires_at: Some(Timestamp(1_796_990_400_000)),
        limit: None,
        parent: None,
        revoked_at: None,
    }
}

fn rejected_as_not_canonical<'b, T>(bytes: &'b [u8])
where
    T: minicbor::Decode<'b, ()> + minicbor::Encode<()> + core::fmt::Debug,
{
    match decode_strict::<T>(bytes) {
        Err(StrictError::NotCanonical { .. } | StrictError::NotDeterministic(_)) => {}
        other => panic!("expected a non-canonical rejection, got {other:?}"),
    }
}

#[test]
fn a_grant_round_trips() {
    let grant = grant();
    let bytes = encode(&grant);
    assert_eq!(decode_strict::<Grant>(&bytes).unwrap(), grant);
}

#[test]
fn the_shared_primitives_have_fixed_encodings() {
    // Effect classes are small integers.
    assert_eq!(encode(&EffectClass::PureRead), [0x00]);
    assert_eq!(encode(&EffectClass::Idempotent), [0x01]);
    assert_eq!(encode(&EffectClass::Compensable), [0x02]);
    assert_eq!(encode(&EffectClass::AtMostOnce), [0x03]);
    for code in 0..=4 {
        let class = EffectClass::from_code(code);
        assert_eq!(class.is_some(), code < 4);
        if let Some(class) = class {
            assert_eq!(encode(&class), [class.code()]);
        }
    }
    assert!(!EffectClass::UNDECLARED.retryable());
    // Digests and keys are byte strings of a fixed length.
    let digest = encode(&Digest([0xab; 32]));
    assert_eq!(digest[..2], [0x58, 0x20]);
    assert_eq!(digest.len(), 34);
    let key = encode(&IdempotencyKey([0x01; 16]));
    assert_eq!(key[0], 0x50);
    assert_eq!(key.len(), 17);
    // Sequence numbers and timestamps are unsigned integers.
    assert_eq!(encode(&JournalSeq(24)), [0x18, 0x18]);
}

#[test]
fn a_digest_of_the_wrong_length_is_rejected() {
    let mut bytes = vec![0x58, 0x1f];
    bytes.extend([0u8; 31]);
    assert!(matches!(
        decode_strict::<Digest>(&bytes),
        Err(StrictError::Malformed(_))
    ));
}

#[test]
fn an_unknown_effect_class_is_rejected() {
    assert!(matches!(
        decode_strict::<EffectClass>(&[0x04]),
        Err(StrictError::Malformed(_))
    ));
}

#[test]
fn an_unknown_field_is_rejected() {
    // A grant with one more member, key 11, holding a byte string: the
    // place a credential would be smuggled into.
    let mut bytes = encode(&grant());
    assert_eq!(bytes[0], 0xa8, "the fixture has eight members");
    bytes[0] = 0xa9;
    bytes.extend([0x0b, 0x44, 0xde, 0xad, 0xbe, 0xef]);
    rejected_as_not_canonical::<Grant>(&bytes);
}

#[test]
fn a_repeated_key_is_rejected() {
    // The last member, the expiry under key 7, appears twice.
    let mut bytes = encode(&grant());
    let expiry = encode(&Timestamp(1_796_990_400_000));
    bytes[0] = 0xa9;
    bytes.push(0x07);
    bytes.extend(&expiry);
    assert!(decode_strict::<Grant>(&bytes).is_err());
}

#[test]
fn members_out_of_order_are_rejected() {
    // {0: 7, 1: "a"} of a two-member map, written with key 1 first.
    #[derive(Debug, PartialEq, minicbor::Encode, minicbor::Decode)]
    #[cbor(map)]
    struct Pair {
        #[n(0)]
        id: u32,
        #[n(1)]
        name: String,
    }
    let ordered = [0xa2, 0x00, 0x07, 0x01, 0x61, b'a'];
    let swapped = [0xa2, 0x01, 0x61, b'a', 0x00, 0x07];
    assert!(decode_strict::<Pair>(&ordered).is_ok());
    rejected_as_not_canonical::<Pair>(&swapped);
}

#[test]
fn an_integer_that_is_not_in_its_shortest_form_is_rejected() {
    assert_eq!(decode_strict::<JournalSeq>(&[0x07]).unwrap(), JournalSeq(7));
    rejected_as_not_canonical::<JournalSeq>(&[0x18, 0x07]);
    rejected_as_not_canonical::<JournalSeq>(&[0x19, 0x00, 0x07]);
}

#[test]
fn an_indefinite_length_is_rejected() {
    // ["a"] with a definite and with an indefinite length.
    assert!(decode_strict::<Vec<String>>(&[0x81, 0x61, b'a']).is_ok());
    assert!(decode_strict::<Vec<String>>(&[0x9f, 0x61, b'a', 0xff]).is_err());
    // "a" as a definite and as an indefinite-length text string.
    assert!(decode_strict::<String>(&[0x61, b'a']).is_ok());
    assert!(decode_strict::<String>(&[0x7f, 0x61, b'a', 0xff]).is_err());
}

#[test]
fn trailing_bytes_are_rejected() {
    rejected_as_not_canonical::<JournalSeq>(&[0x07, 0x00]);
}

#[test]
fn a_value_round_trips_with_its_keys_in_encoding_order() {
    let value = Value::map([
        ("total_minor_units", Value::Int(480_000)),
        ("b", Value::Bool(true)),
        ("aa", Value::Null),
        ("a", Value::List(vec![Value::Int(-1), Value::text("x")])),
    ]);
    let bytes = encode(&value);
    assert_eq!(decode_strict::<Value>(&bytes).unwrap(), value);
    let Value::Map(map) = &value else {
        unreachable!()
    };
    let keys: Vec<&str> = map.iter().map(|(key, _)| key).collect();
    assert_eq!(keys, ["a", "b", "aa", "total_minor_units"]);
}

#[test]
fn a_value_holds_no_byte_string_float_or_tag() {
    // A byte string: the shape of a key, a cache or an encrypted blob.
    assert!(decode_strict::<Value>(&[0x44, 0xde, 0xad, 0xbe, 0xef]).is_err());
    // The same, inside a map.
    assert!(decode_strict::<Value>(&[0xa1, 0x61, b'k', 0x41, 0x00]).is_err());
    // A float, 1.5.
    assert!(decode_strict::<Value>(&[0xf9, 0x3e, 0x00]).is_err());
    // A tagged value, tag 1.
    assert!(decode_strict::<Value>(&[0xc1, 0x00]).is_err());
    // A map with an integer key.
    assert!(decode_strict::<Value>(&[0xa1, 0x00, 0x00]).is_err());
}

#[test]
fn value_map_keys_out_of_order_or_repeated_are_rejected() {
    let ordered = [0xa2, 0x61, b'a', 0x00, 0x61, b'b', 0x00];
    let swapped = [0xa2, 0x61, b'b', 0x00, 0x61, b'a', 0x00];
    let repeated = [0xa2, 0x61, b'a', 0x00, 0x61, b'a', 0x01];
    let long_before_short = [0xa2, 0x62, b'a', b'a', 0x00, 0x61, b'b', 0x00];
    assert!(decode_strict::<Value>(&ordered).is_ok());
    assert!(decode_strict::<Value>(&swapped).is_err());
    assert!(decode_strict::<Value>(&repeated).is_err());
    assert!(decode_strict::<Value>(&long_before_short).is_err());
}

#[test]
fn a_value_nested_too_deeply_is_rejected() {
    let mut bytes = vec![0x81; pas_model::value::MAX_DEPTH + 2];
    bytes.push(0x00);
    assert!(decode_strict::<Value>(&bytes).is_err());
    let mut bytes = vec![0x81; pas_model::value::MAX_DEPTH];
    bytes.push(0x00);
    assert!(decode_strict::<Value>(&bytes).is_ok());
}
