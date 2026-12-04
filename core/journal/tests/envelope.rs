//! The signature envelope: signing, verification on the stored bytes, and
//! the ways a signed object is rejected.

use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use pas_journal::cbor;
use pas_journal::envelope::{
    CONTEXT_JOURNAL_ENTRY, Error, KEY_LEN, Signer, SignerError, Unverified, digest, open, sign,
    signed_len,
};

/// A fixed key, so that the tests are reproducible.
fn key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

/// `{1: "entry", 2: h'0102'}`
const PAYLOAD: &[u8] = &[
    0xa2, 0x01, 0x65, b'e', b'n', b't', b'r', b'y', 0x02, 0x42, 0x01, 0x02,
];

fn signed(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; signed_len(payload.len()).unwrap()];
    let written = sign(&key(), CONTEXT_JOURNAL_ENTRY, payload, &mut out).unwrap();
    assert_eq!(written, out.len());
    out
}

#[test]
fn a_signed_object_verifies_and_yields_its_payload() {
    let key = key();
    let bytes = signed(PAYLOAD);
    assert_eq!(cbor::validate(&bytes), Ok(()));

    let unverified = Unverified::parse(&bytes).unwrap();
    assert_eq!(unverified.claimed_signer(), &Signer::public_key(&key));

    let verified = unverified
        .verify(CONTEXT_JOURNAL_ENTRY, &Signer::public_key(&key))
        .unwrap();
    assert_eq!(verified.payload(), PAYLOAD);
    assert_eq!(verified.signer(), &Signer::public_key(&key));
    assert_eq!(verified.as_bytes(), bytes);
    assert_eq!(verified.digest(), digest(&bytes));
}

#[test]
fn signing_is_deterministic() {
    assert_eq!(signed(PAYLOAD), signed(PAYLOAD));
}

/// Rebuilds the `Sig_structure` of RFC 9052 as one contiguous message and
/// checks the signature with the library's single-message strict
/// verification, independently of the envelope code.
#[test]
fn the_signature_covers_the_cose_sig_structure() {
    let key = key();
    let bytes = signed(PAYLOAD);

    let mut protected = vec![0xa2, 0x01, 0x27, 0x04, 0x58, 0x20];
    protected.extend_from_slice(key.verifying_key().as_bytes());

    let mut buffer = [0u8; 256];
    let mut e = cbor::Encoder::new(&mut buffer);
    e.array(4).unwrap();
    e.str("Signature1").unwrap();
    e.bytes(&protected).unwrap();
    e.bytes(CONTEXT_JOURNAL_ENTRY).unwrap();
    e.bytes(PAYLOAD).unwrap();
    let sig_structure = e.finish();

    let signature = Signature::from_slice(&bytes[bytes.len() - 64..]).unwrap();
    key.verifying_key()
        .verify_strict(sig_structure, &signature)
        .unwrap();

    // And the layout of the object itself is the one the profile states.
    let mut buffer = [0u8; 256];
    let mut e = cbor::Encoder::new(&mut buffer);
    e.array(4).unwrap();
    e.bytes(&protected).unwrap();
    e.map(0).unwrap();
    e.bytes(PAYLOAD).unwrap();
    e.bytes(&signature.to_bytes()).unwrap();
    assert_eq!(e.finish(), bytes);
}

#[test]
fn any_flipped_bit_is_rejected() {
    let public = Signer::public_key(&key());
    let bytes = signed(PAYLOAD);
    for index in 0..bytes.len() {
        for bit in 0..8 {
            let mut tampered = bytes.clone();
            tampered[index] ^= 1 << bit;
            assert!(
                open(&tampered, CONTEXT_JOURNAL_ENTRY, &public).is_err(),
                "bit {bit} of byte {index} flipped and still accepted"
            );
        }
    }
}

#[test]
fn any_truncation_or_extension_is_rejected() {
    let public = Signer::public_key(&key());
    let bytes = signed(PAYLOAD);
    for length in 0..bytes.len() {
        assert!(open(&bytes[..length], CONTEXT_JOURNAL_ENTRY, &public).is_err());
    }
    let mut extended = bytes.clone();
    extended.push(0x00);
    assert_eq!(
        open(&extended, CONTEXT_JOURNAL_ENTRY, &public).unwrap_err(),
        Error::Encoding(cbor::Error::TrailingBytes)
    );
}

#[test]
fn another_context_is_rejected() {
    let public = Signer::public_key(&key());
    let bytes = signed(PAYLOAD);
    assert_eq!(
        open(&bytes, b"pas.something.else.v0", &public).unwrap_err(),
        Error::BadSignature
    );
}

#[test]
fn another_signer_is_rejected() {
    let other = SigningKey::from_bytes(&[8u8; 32]);
    let bytes = signed(PAYLOAD);
    assert_eq!(
        open(&bytes, CONTEXT_JOURNAL_ENTRY, &Signer::public_key(&other)).unwrap_err(),
        Error::WrongSigner
    );
}

/// Swapping the key in the header for the attacker's own, and re-signing,
/// produces a valid object of the attacker, not of the expected signer.
#[test]
fn a_resigned_object_is_not_the_expected_signers() {
    let public = Signer::public_key(&key());
    let attacker = SigningKey::from_bytes(&[9u8; 32]);
    let mut out = vec![0u8; signed_len(PAYLOAD.len()).unwrap()];
    sign(&attacker, CONTEXT_JOURNAL_ENTRY, PAYLOAD, &mut out).unwrap();
    assert_eq!(
        open(&out, CONTEXT_JOURNAL_ENTRY, &public).unwrap_err(),
        Error::WrongSigner
    );
}

#[test]
fn a_small_order_key_is_rejected() {
    /// A signer that claims the identity point as its key.
    struct Weak;
    impl Signer for Weak {
        fn public_key(&self) -> [u8; KEY_LEN] {
            let mut identity = [0u8; KEY_LEN];
            identity[0] = 1;
            identity
        }
        fn sign(&self, _: &[&[u8]]) -> Result<[u8; 64], SignerError> {
            // R = identity, S = 0 satisfies the verification equation for
            // any message under a small-order key.
            let mut signature = [0u8; 64];
            signature[0] = 1;
            Ok(signature)
        }
    }
    assert!(
        VerifyingKey::from_bytes(&Weak.public_key())
            .unwrap()
            .is_weak()
    );

    let mut out = vec![0u8; signed_len(PAYLOAD.len()).unwrap()];
    sign(&Weak, CONTEXT_JOURNAL_ENTRY, PAYLOAD, &mut out).unwrap();
    assert_eq!(
        open(&out, CONTEXT_JOURNAL_ENTRY, &Weak.public_key()).unwrap_err(),
        Error::InvalidKey
    );
}

#[test]
fn a_non_deterministic_payload_is_not_signed() {
    let mut out = [0u8; 256];
    // {2: 0, 1: 0}: unsorted keys.
    assert_eq!(
        sign(
            &key(),
            CONTEXT_JOURNAL_ENTRY,
            &[0xa2, 0x02, 0x00, 0x01, 0x00],
            &mut out
        ),
        Err(Error::Payload(cbor::Error::KeyOrder))
    );
    // Two items instead of one.
    assert_eq!(
        sign(&key(), CONTEXT_JOURNAL_ENTRY, &[0x00, 0x00], &mut out),
        Err(Error::Payload(cbor::Error::TrailingBytes))
    );
    assert_eq!(
        sign(&key(), CONTEXT_JOURNAL_ENTRY, &[], &mut out),
        Err(Error::Payload(cbor::Error::Truncated))
    );
}

/// A correctly signed object whose payload is not deterministic is rejected
/// before the signature is looked at. `sign` refuses to produce one, so it is
/// assembled by hand here.
#[test]
fn a_signed_non_deterministic_payload_is_rejected() {
    let key = key();
    let payload = [0xa2, 0x02, 0x00, 0x01, 0x00];
    let bytes = assemble(&key, &[0xa0], &payload, None);
    assert_eq!(
        open(&bytes, CONTEXT_JOURNAL_ENTRY, &Signer::public_key(&key)).unwrap_err(),
        Error::Payload(cbor::Error::KeyOrder)
    );
}

#[test]
fn headers_outside_the_profile_are_rejected() {
    let key = key();
    let public = Signer::public_key(&key);

    // A non-empty unprotected header.
    let bytes = assemble(&key, &[0xa1, 0x04, 0x40], PAYLOAD, None);
    assert_eq!(
        open(&bytes, CONTEXT_JOURNAL_ENTRY, &public).unwrap_err(),
        Error::UnprotectedHeader
    );
    // An unprotected header that is not a map.
    let bytes = assemble(&key, &[0x80], PAYLOAD, None);
    assert_eq!(
        open(&bytes, CONTEXT_JOURNAL_ENTRY, &public).unwrap_err(),
        Error::UnprotectedHeader
    );

    // Another algorithm (-7, ES256) in the protected header.
    let mut protected = vec![0xa2, 0x01, 0x26, 0x04, 0x58, 0x20];
    protected.extend_from_slice(&public);
    let bytes = assemble(&key, &[0xa0], PAYLOAD, Some(&protected));
    assert_eq!(
        open(&bytes, CONTEXT_JOURNAL_ENTRY, &public).unwrap_err(),
        Error::ProtectedHeader
    );

    // An additional protected parameter.
    let mut protected = vec![0xa3, 0x01, 0x27, 0x04, 0x58, 0x20];
    protected.extend_from_slice(&public);
    protected.extend_from_slice(&[0x05, 0x40]);
    let bytes = assemble(&key, &[0xa0], PAYLOAD, Some(&protected));
    assert_eq!(
        open(&bytes, CONTEXT_JOURNAL_ENTRY, &public).unwrap_err(),
        Error::ProtectedHeader
    );
}

#[test]
fn other_shapes_are_rejected() {
    let public = Signer::public_key(&key());
    // The tagged form of COSE_Sign1.
    let mut tagged = vec![0xd2];
    tagged.extend_from_slice(&signed(PAYLOAD));
    assert_eq!(
        open(&tagged, CONTEXT_JOURNAL_ENTRY, &public).unwrap_err(),
        Error::Encoding(cbor::Error::Tag)
    );
    // An array of three elements, and something that is not an array.
    assert_eq!(
        open(&[0x83, 0x40, 0xa0, 0x40], CONTEXT_JOURNAL_ENTRY, &public).unwrap_err(),
        Error::Encoding(cbor::Error::UnexpectedType)
    );
    assert_eq!(
        open(&[0x00], CONTEXT_JOURNAL_ENTRY, &public).unwrap_err(),
        Error::Encoding(cbor::Error::UnexpectedType)
    );
    // A detached payload (null in place of the byte string).
    let bytes = signed(PAYLOAD);
    let mut detached = bytes[..42].to_vec();
    detached.push(0xf6);
    detached.extend_from_slice(&bytes[bytes.len() - 66..]);
    assert_eq!(
        open(&detached, CONTEXT_JOURNAL_ENTRY, &public).unwrap_err(),
        Error::Encoding(cbor::Error::UnexpectedType)
    );
    // A signature of the wrong length.
    let mut short = bytes[..bytes.len() - 66].to_vec();
    short.extend_from_slice(&[0x58, 0x3f]);
    short.extend_from_slice(&[0u8; 63]);
    assert_eq!(
        open(&short, CONTEXT_JOURNAL_ENTRY, &public).unwrap_err(),
        Error::SignatureLength
    );
}

#[test]
fn a_small_buffer_is_reported() {
    let mut out = vec![0u8; signed_len(PAYLOAD.len()).unwrap() - 1];
    assert_eq!(
        sign(&key(), CONTEXT_JOURNAL_ENTRY, PAYLOAD, &mut out),
        Err(Error::BufferFull)
    );
}

#[test]
fn a_failing_signer_is_reported() {
    struct Broken;
    impl Signer for Broken {
        fn public_key(&self) -> [u8; KEY_LEN] {
            [0u8; KEY_LEN]
        }
        fn sign(&self, _: &[&[u8]]) -> Result<[u8; 64], SignerError> {
            Err(SignerError)
        }
    }
    let mut out = [0u8; 256];
    assert_eq!(
        sign(&Broken, CONTEXT_JOURNAL_ENTRY, PAYLOAD, &mut out),
        Err(Error::Signer)
    );
}

/// Builds a signed object by hand, with a valid signature over whatever
/// headers and payload are given, to reach the checks that `sign` makes
/// unreachable.
fn assemble(
    key: &SigningKey,
    unprotected: &[u8],
    payload: &[u8],
    protected: Option<&[u8]>,
) -> Vec<u8> {
    let default_protected = {
        let mut header = vec![0xa2, 0x01, 0x27, 0x04, 0x58, 0x20];
        header.extend_from_slice(key.verifying_key().as_bytes());
        header
    };
    let protected = protected.unwrap_or(&default_protected);

    let mut buffer = [0u8; 512];
    let mut e = cbor::Encoder::new(&mut buffer);
    e.array(4).unwrap();
    e.str("Signature1").unwrap();
    e.bytes(protected).unwrap();
    e.bytes(CONTEXT_JOURNAL_ENTRY).unwrap();
    e.bytes(payload).unwrap();
    let signature = ed25519_dalek::Signer::sign(key, e.finish());

    let mut out = vec![0x84];
    let mut buffer = [0u8; 512];
    let mut e = cbor::Encoder::new(&mut buffer);
    e.bytes(protected).unwrap();
    out.extend_from_slice(e.finish());
    out.extend_from_slice(unprotected);
    let mut buffer = [0u8; 512];
    let mut e = cbor::Encoder::new(&mut buffer);
    e.bytes(payload).unwrap();
    e.bytes(&signature.to_bytes()).unwrap();
    out.extend_from_slice(e.finish());
    out
}
