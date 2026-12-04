//! The deterministic CBOR rules: what is accepted, and each way of being
//! rejected.

use pas_cbor::{Decoder, Encoder, Error, Kind, MAX_DEPTH, validate};

fn encode(write: impl FnOnce(&mut Encoder<'_>) -> Result<(), Error>) -> Vec<u8> {
    let mut buffer = [0u8; 256];
    let mut encoder = Encoder::new(&mut buffer);
    write(&mut encoder).expect("the buffer is large enough");
    encoder.finish().to_vec()
}

#[test]
fn integers_use_the_shortest_form() {
    let cases: [(u64, &[u8]); 9] = [
        (0, &[0x00]),
        (23, &[0x17]),
        (24, &[0x18, 0x18]),
        (255, &[0x18, 0xff]),
        (256, &[0x19, 0x01, 0x00]),
        (65_535, &[0x19, 0xff, 0xff]),
        (65_536, &[0x1a, 0x00, 0x01, 0x00, 0x00]),
        (
            4_294_967_296,
            &[0x1b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00],
        ),
        (
            u64::MAX,
            &[0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ),
    ];
    for (value, expected) in cases {
        let bytes = encode(|e| e.u64(value));
        assert_eq!(bytes, expected, "encoding of {value}");
        assert_eq!(validate(&bytes), Ok(()));
        assert_eq!(Decoder::new(&bytes).u64(), Ok(value));
    }
}

#[test]
fn negative_integers_round_trip() {
    let cases: [(i64, &[u8]); 5] = [
        (-1, &[0x20]),
        (-8, &[0x27]),
        (-24, &[0x37]),
        (-25, &[0x38, 0x18]),
        (
            i64::MIN,
            &[0x3b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ),
    ];
    for (value, expected) in cases {
        let bytes = encode(|e| e.i64(value));
        assert_eq!(bytes, expected, "encoding of {value}");
        assert_eq!(Decoder::new(&bytes).i64(), Ok(value));
    }
    let bytes = encode(|e| e.i64(i64::MAX));
    assert_eq!(Decoder::new(&bytes).i64(), Ok(i64::MAX));
}

#[test]
fn a_structure_round_trips() {
    let bytes = encode(|e| {
        e.map(3)?;
        e.u64(1)?;
        e.str("journal")?;
        e.u64(2)?;
        e.array(3)?;
        e.bool(true)?;
        e.null()?;
        e.bytes(&[0xde, 0xad])?;
        e.str("a")?;
        e.i64(-7)
    });
    assert_eq!(validate(&bytes), Ok(()));

    let mut d = Decoder::new(&bytes);
    assert_eq!(d.peek(), Ok(Kind::Map));
    assert_eq!(d.map(), Ok(3));
    assert_eq!(d.u64(), Ok(1));
    assert_eq!(d.str(), Ok("journal"));
    assert_eq!(d.u64(), Ok(2));
    assert_eq!(d.array(), Ok(3));
    assert_eq!(d.bool(), Ok(true));
    assert_eq!(d.null(), Ok(()));
    assert_eq!(d.bytes(), Ok(&[0xde, 0xad][..]));
    assert_eq!(d.str(), Ok("a"));
    assert_eq!(d.i64(), Ok(-7));
    assert_eq!(d.end(), Ok(()));
}

#[test]
fn skip_returns_the_encoding_of_one_item() {
    let bytes = encode(|e| {
        e.array(2)?;
        e.u64(500)?;
        e.str("x")?;
        e.u64(9)
    });
    let mut d = Decoder::new(&bytes);
    assert_eq!(d.skip(), Ok(&bytes[..bytes.len() - 1]));
    assert_eq!(d.u64(), Ok(9));
}

#[test]
fn rejects_non_shortest_forms() {
    let cases: [&[u8]; 8] = [
        // 23 in one extra byte, 255 in two, 65535 in four, 2^32 - 1 in eight.
        &[0x18, 0x17],
        &[0x19, 0x00, 0xff],
        &[0x1a, 0x00, 0x00, 0xff, 0xff],
        &[0x1b, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff],
        // The same rule for a negative integer and for lengths.
        &[0x38, 0x17],
        &[0x58, 0x01, 0xaa],
        &[0x78, 0x01, b'a'],
        &[0x98, 0x01, 0x00],
    ];
    for bytes in cases {
        assert_eq!(validate(bytes), Err(Error::NonShortest), "{bytes:02x?}");
    }
    assert_eq!(validate(&[0xb8, 0x01, 0x00, 0x00]), Err(Error::NonShortest));
}

#[test]
fn rejects_indefinite_lengths() {
    let cases: [&[u8]; 5] = [
        &[0x5f, 0x41, 0xaa, 0xff],
        &[0x7f, 0x61, b'a', 0xff],
        &[0x9f, 0x01, 0xff],
        &[0xbf, 0x01, 0x02, 0xff],
        // A break code on its own.
        &[0xff],
    ];
    for bytes in cases {
        assert_eq!(validate(bytes), Err(Error::Indefinite), "{bytes:02x?}");
    }
}

#[test]
fn rejects_floats() {
    let cases: [&[u8]; 3] = [
        &[0xf9, 0x3c, 0x00],
        &[0xfa, 0x3f, 0x80, 0x00, 0x00],
        &[0xfb, 0x3f, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
    ];
    for bytes in cases {
        assert_eq!(validate(bytes), Err(Error::Float), "{bytes:02x?}");
    }
}

#[test]
fn rejects_tags() {
    // Tag 1 on an integer, and the COSE_Sign1 tag on an array.
    assert_eq!(validate(&[0xc1, 0x00]), Err(Error::Tag));
    assert_eq!(validate(&[0xd2, 0x80]), Err(Error::Tag));
}

#[test]
fn rejects_other_simple_values_and_reserved_information() {
    // undefined, an unassigned simple value, a two-byte simple value.
    assert_eq!(validate(&[0xf7]), Err(Error::UnsupportedSimple));
    assert_eq!(validate(&[0xe0]), Err(Error::UnsupportedSimple));
    assert_eq!(validate(&[0xf8, 0x20]), Err(Error::UnsupportedSimple));
    for bytes in [[0x1c], [0x5d], [0x9e], [0xfc]] {
        assert_eq!(validate(&bytes), Err(Error::Reserved), "{bytes:02x?}");
    }
}

#[test]
fn rejects_unsorted_map_keys() {
    // {2: 0, 1: 0}
    assert_eq!(
        validate(&[0xa2, 0x02, 0x00, 0x01, 0x00]),
        Err(Error::KeyOrder)
    );
    // {"b": 0, "a": 0}
    assert_eq!(
        validate(&[0xa2, 0x61, b'b', 0x00, 0x61, b'a', 0x00]),
        Err(Error::KeyOrder)
    );
    // {"a": 0, 1: 0}: an integer key sorts before a text key.
    assert_eq!(
        validate(&[0xa2, 0x61, b'a', 0x00, 0x01, 0x00]),
        Err(Error::KeyOrder)
    );
    // The order is bytewise on the encoding, not numeric: 24 (0x18 0x18)
    // sorts before -1 (0x20).
    assert_eq!(
        validate(&[0xa2, 0x20, 0x00, 0x18, 0x18, 0x00]),
        Err(Error::KeyOrder)
    );
    assert_eq!(validate(&[0xa2, 0x18, 0x18, 0x00, 0x20, 0x00]), Ok(()));
    // Bytewise, not length-first: "aa" sorts before "b".
    assert_eq!(
        validate(&[0xa2, 0x62, b'a', b'a', 0x00, 0x61, b'b', 0x00]),
        Err(Error::KeyOrder)
    );
    assert_eq!(
        validate(&[0xa2, 0x61, b'b', 0x00, 0x62, b'a', b'a', 0x00]),
        Ok(())
    );
}

#[test]
fn rejects_duplicate_map_keys() {
    assert_eq!(
        validate(&[0xa2, 0x01, 0x00, 0x01, 0x01]),
        Err(Error::DuplicateKey)
    );
    // A duplicate inside a nested map is found too.
    assert_eq!(
        validate(&[0xa1, 0x01, 0xa2, 0x61, b'k', 0x00, 0x61, b'k', 0x00]),
        Err(Error::DuplicateKey)
    );
}

#[test]
fn rejects_map_keys_of_other_types() {
    let cases: [&[u8]; 5] = [
        &[0xa1, 0x41, 0xaa, 0x00],
        &[0xa1, 0x80, 0x00],
        &[0xa1, 0xa0, 0x00],
        &[0xa1, 0xf5, 0x00],
        &[0xa1, 0xf6, 0x00],
    ];
    for bytes in cases {
        assert_eq!(validate(bytes), Err(Error::KeyType), "{bytes:02x?}");
    }
}

#[test]
fn rejects_integers_out_of_range() {
    // -2^63 - 1 does not fit a signed 64-bit integer.
    let bytes = [0x3b, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    assert_eq!(validate(&bytes), Err(Error::IntegerRange));
    // 2^63 is a valid unsigned integer, but not a valid `i64`.
    let bytes = encode(|e| e.u64(1 << 63));
    assert_eq!(validate(&bytes), Ok(()));
    assert_eq!(Decoder::new(&bytes).i64(), Err(Error::IntegerRange));
}

#[test]
fn rejects_invalid_utf8() {
    assert_eq!(validate(&[0x62, 0xc3, 0x28]), Err(Error::InvalidUtf8));
    assert_eq!(validate(&[0xa1, 0x61, 0xff, 0x00]), Err(Error::InvalidUtf8));
    assert_eq!(Decoder::new(&[0x61, 0xff]).str(), Err(Error::InvalidUtf8));
}

#[test]
fn rejects_truncated_input() {
    let cases: [&[u8]; 7] = [
        &[],
        &[0x18],
        &[0x19, 0x01],
        &[0x42, 0xaa],
        &[0x82, 0x00],
        &[0xa1, 0x00],
        // A length far beyond the input must not be trusted.
        &[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
    ];
    for bytes in cases {
        assert_eq!(validate(bytes), Err(Error::Truncated), "{bytes:02x?}");
    }
    // An element count far beyond the input fails without looping over it.
    let bytes = [0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    assert_eq!(validate(&bytes), Err(Error::Truncated));
}

#[test]
fn rejects_trailing_bytes() {
    assert_eq!(validate(&[0x00, 0x00]), Err(Error::TrailingBytes));
    assert_eq!(validate(&[0x80, 0xf6]), Err(Error::TrailingBytes));
}

#[test]
fn limits_nesting_depth() {
    let nested = |levels: usize| {
        let mut bytes = vec![0x81; levels];
        bytes.push(0x00);
        bytes
    };
    assert_eq!(validate(&nested(MAX_DEPTH)), Ok(()));
    assert_eq!(validate(&nested(MAX_DEPTH + 1)), Err(Error::DepthExceeded));

    let mut maps = Vec::new();
    for _ in 0..=MAX_DEPTH {
        maps.extend_from_slice(&[0xa1, 0x00]);
    }
    maps.push(0x00);
    assert_eq!(validate(&maps), Err(Error::DepthExceeded));
}

#[test]
fn typed_reads_reject_other_types() {
    let bytes = encode(|e| e.str("text"));
    assert_eq!(Decoder::new(&bytes).u64(), Err(Error::UnexpectedType));
    assert_eq!(Decoder::new(&bytes).i64(), Err(Error::UnexpectedType));
    assert_eq!(Decoder::new(&bytes).bytes(), Err(Error::UnexpectedType));
    assert_eq!(Decoder::new(&bytes).array(), Err(Error::UnexpectedType));
    assert_eq!(Decoder::new(&bytes).map(), Err(Error::UnexpectedType));
    assert_eq!(Decoder::new(&bytes).bool(), Err(Error::UnexpectedType));
    assert_eq!(Decoder::new(&bytes).null(), Err(Error::UnexpectedType));
    assert_eq!(Decoder::new(&[0x00]).str(), Err(Error::UnexpectedType));

    let bytes = encode(|e| e.bytes(&[1, 2, 3]));
    assert_eq!(Decoder::new(&bytes).bytes_exact::<3>(), Ok(&[1, 2, 3]));
    assert_eq!(
        Decoder::new(&bytes).bytes_exact::<4>(),
        Err(Error::UnexpectedType)
    );
}

#[test]
fn the_encoder_reports_a_full_buffer() {
    let mut buffer = [0u8; 3];
    let mut encoder = Encoder::new(&mut buffer);
    assert!(encoder.is_empty());
    assert_eq!(encoder.u64(1000), Ok(()));
    assert_eq!(encoder.len(), 3);
    assert_eq!(encoder.u64(0), Err(Error::BufferFull));
    assert_eq!(encoder.as_bytes(), [0x19, 0x03, 0xe8]);
}
