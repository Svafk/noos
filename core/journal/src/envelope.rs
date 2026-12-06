//! The signature envelope: a restricted profile of `COSE_Sign1`.
//!
//! A signed object is an untagged `COSE_Sign1` structure (RFC 9052,
//! section 4.2) in deterministic encoding:
//!
//! ```text
//! [
//!   protected:   bstr .cbor { 1: -8, 4: bstr .size 32 },  ; alg EdDSA, kid
//!   unprotected: {},
//!   payload:     bstr .cbor any,
//!   signature:   bstr .size 64
//! ]
//! ```
//!
//! The key identifier is the signer's Ed25519 public key. The signature
//! covers the `Sig_structure` of RFC 9052, section 4.4, whose `external_aad`
//! is a context label naming the class of object, so that a signature made
//! for one class cannot be presented as another.
//!
//! Verification works on the stored bytes. Nothing is re-serialised, and the
//! payload can only be reached through a [`Verified`] value.

use ed25519_dalek::ed25519::signature::{MultipartSigner, MultipartVerifier};
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::cbor::{self, Decoder};

/// The length of an Ed25519 public key.
pub const KEY_LEN: usize = 32;
/// The length of an Ed25519 signature.
pub const SIGNATURE_LEN: usize = 64;
/// The length of a SHA-256 digest.
pub const DIGEST_LEN: usize = 32;

/// The context label for journal entries.
pub const CONTEXT_JOURNAL_ENTRY: &[u8] = b"pas.journal.entry.v0";

/// The context label for certificates of the lease authority.
pub const CONTEXT_LEASE_CERTIFICATE: &[u8] = b"pas.lease.certificate.v0";

/// Whether `key` is an Ed25519 public key that a signature can be verified
/// against: a point on the curve that is not of small order.
pub fn valid_key(key: &[u8; KEY_LEN]) -> bool {
    VerifyingKey::from_bytes(key).is_ok_and(|key| !key.is_weak())
}

/// The serialised protected header up to the key: `{1: -8, 4: h'` (32 bytes).
const PROTECTED_PREFIX: [u8; 6] = [0xa2, 0x01, 0x27, 0x04, 0x58, 0x20];
const PROTECTED_LEN: usize = PROTECTED_PREFIX.len() + KEY_LEN;
/// The head of the byte string that wraps the protected header.
const PROTECTED_HEAD: [u8; 2] = [0x58, PROTECTED_LEN as u8];
/// The head of a four-element array.
const ARRAY_4: u8 = 0x84;
/// An empty map: the unprotected header.
const EMPTY_MAP: u8 = 0xa0;
/// The head of the byte string that holds the signature.
const SIGNATURE_HEAD: [u8; 2] = [0x58, SIGNATURE_LEN as u8];
/// The start of a `Sig_structure`: a four-element array whose first element
/// is the text string `"Signature1"`.
const SIG_STRUCTURE_PREFIX: [u8; 12] = *b"\x84\x6aSignature1";

/// Why an object could not be signed, or why a signed object was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The object is not deterministic CBOR, or is not a four-element array
    /// of the expected item types.
    Encoding(cbor::Error),
    /// The protected header is not exactly `{1: -8, 4: <32-byte key>}`.
    ProtectedHeader,
    /// The unprotected header is not an empty map.
    UnprotectedHeader,
    /// The payload is not a single deterministically encoded data item.
    Payload(cbor::Error),
    /// The signature is not 64 bytes long.
    SignatureLength,
    /// The object names a signer other than the expected one.
    WrongSigner,
    /// The public key is not a valid Ed25519 point, or has small order.
    InvalidKey,
    /// The signature does not verify.
    BadSignature,
    /// The object does not have the hash by which it was named.
    DigestMismatch,
    /// The signer failed to produce a signature.
    Signer,
    /// The output buffer is too small.
    BufferFull,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Encoding(error) => write!(f, "malformed envelope: {error}"),
            Self::ProtectedHeader => f.write_str("protected header outside the profile"),
            Self::UnprotectedHeader => f.write_str("unprotected header is not empty"),
            Self::Payload(error) => write!(f, "payload is not deterministic: {error}"),
            Self::SignatureLength => f.write_str("signature is not 64 bytes long"),
            Self::WrongSigner => f.write_str("signed by an unexpected key"),
            Self::InvalidKey => f.write_str("invalid public key"),
            Self::BadSignature => f.write_str("signature does not verify"),
            Self::DigestMismatch => f.write_str("object does not have the expected hash"),
            Self::Signer => f.write_str("signer failed"),
            Self::BufferFull => f.write_str("output buffer too small"),
        }
    }
}

impl core::error::Error for Error {}

/// The signer failed to produce a signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignerError;

/// Something that holds an Ed25519 private key and signs with it.
///
/// The private key never leaves the implementation, so it may live in
/// hardware. The message is passed in parts that are signed as if they were
/// concatenated.
pub trait Signer {
    /// The public key that verifies this signer's signatures.
    fn public_key(&self) -> [u8; KEY_LEN];

    /// Signs the concatenation of `message` with pure Ed25519 (RFC 8032).
    fn sign(&self, message: &[&[u8]]) -> Result<[u8; SIGNATURE_LEN], SignerError>;
}

impl Signer for SigningKey {
    fn public_key(&self) -> [u8; KEY_LEN] {
        self.verifying_key().to_bytes()
    }

    fn sign(&self, message: &[&[u8]]) -> Result<[u8; SIGNATURE_LEN], SignerError> {
        self.try_multipart_sign(message)
            .map(|signature| signature.to_bytes())
            .map_err(|_| SignerError)
    }
}

/// The SHA-256 digest of `bytes`.
///
/// Applied to the complete bytes of a signed object, this is the value that
/// links one journal entry to the next.
pub fn digest(bytes: &[u8]) -> [u8; DIGEST_LEN] {
    Sha256::digest(bytes).into()
}

/// The length of the signed object that wraps a payload of `payload_len`
/// bytes, or `None` if it does not fit `usize`.
pub fn signed_len(payload_len: usize) -> Option<usize> {
    let mut head = [0u8; 9];
    let fixed = 1 + PROTECTED_HEAD.len() + PROTECTED_LEN + 1 + SIGNATURE_HEAD.len() + SIGNATURE_LEN;
    fixed
        .checked_add(cbor::bytes_head(payload_len, &mut head))?
        .checked_add(payload_len)
}

/// Signs `payload` and writes the signed object to `out`.
///
/// `payload` must be a single deterministically encoded data item; anything
/// else is refused, so that nothing is signed which a verifier would reject.
/// `context` names the class of object, for example
/// [`CONTEXT_JOURNAL_ENTRY`]. Returns the number of bytes written, which is
/// [`signed_len`] of the payload length.
pub fn sign<S: Signer + ?Sized>(
    signer: &S,
    context: &[u8],
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, Error> {
    cbor::validate(payload).map_err(Error::Payload)?;

    let mut protected = [0u8; PROTECTED_HEAD.len() + PROTECTED_LEN];
    protected[..2].copy_from_slice(&PROTECTED_HEAD);
    protected[2..8].copy_from_slice(&PROTECTED_PREFIX);
    protected[8..].copy_from_slice(&signer.public_key());

    let mut head = [0u8; 9];
    let head_len = cbor::bytes_head(payload.len(), &mut head);
    let payload_head = &head[..head_len];

    let signature = sign_structure(signer, &protected, context, payload_head, payload)?;

    let mut encoder = cbor::Encoder::new(out);
    let parts: [&[u8]; 7] = [
        &[ARRAY_4],
        &protected,
        &[EMPTY_MAP],
        payload_head,
        payload,
        &SIGNATURE_HEAD,
        &signature,
    ];
    for part in parts {
        encoder.raw(part).map_err(|_| Error::BufferFull)?;
    }
    Ok(encoder.len())
}

fn sign_structure<S: Signer + ?Sized>(
    signer: &S,
    protected: &[u8],
    context: &[u8],
    payload_head: &[u8],
    payload: &[u8],
) -> Result<[u8; SIGNATURE_LEN], Error> {
    let mut head = [0u8; 9];
    let head_len = cbor::bytes_head(context.len(), &mut head);
    signer
        .sign(&[
            &SIG_STRUCTURE_PREFIX,
            protected,
            &head[..head_len],
            context,
            payload_head,
            payload,
        ])
        .map_err(|_| Error::Signer)
}

/// A signed object whose structure has been checked but whose signature has
/// not.
///
/// It exposes only what is needed to decide which key to verify against.
#[derive(Debug, Clone, Copy)]
pub struct Unverified<'a> {
    bytes: &'a [u8],
    /// The protected header as it appears in `bytes`: a byte string, head
    /// included.
    protected: &'a [u8],
    signer: &'a [u8; KEY_LEN],
    /// The payload as it appears in `bytes`: a byte string, head included.
    payload_item: &'a [u8],
    payload: &'a [u8],
    signature: &'a [u8; SIGNATURE_LEN],
}

impl<'a> Unverified<'a> {
    /// Checks that `bytes` is exactly one signed object of the profile.
    ///
    /// This checks the encoding, the headers, the length of the signature
    /// and that the payload is deterministic CBOR. It does not check the
    /// signature.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        let mut decoder = Decoder::new(bytes);
        if decoder.array().map_err(Error::Encoding)? != 4 {
            return Err(Error::Encoding(cbor::Error::UnexpectedType));
        }

        let protected_start = decoder.position();
        let header = decoder.bytes().map_err(Error::Encoding)?;
        let protected = &bytes[protected_start..decoder.position()];
        let signer = header
            .strip_prefix(&PROTECTED_PREFIX)
            .and_then(|key| <&[u8; KEY_LEN]>::try_from(key).ok())
            .ok_or(Error::ProtectedHeader)?;

        match decoder.map() {
            Ok(0) => {}
            Ok(_) | Err(cbor::Error::UnexpectedType) => return Err(Error::UnprotectedHeader),
            Err(error) => return Err(Error::Encoding(error)),
        }

        let payload_start = decoder.position();
        let payload = decoder.bytes().map_err(Error::Encoding)?;
        let payload_item = &bytes[payload_start..decoder.position()];
        cbor::validate(payload).map_err(Error::Payload)?;

        let signature = decoder
            .bytes()
            .map_err(Error::Encoding)?
            .try_into()
            .map_err(|_| Error::SignatureLength)?;
        decoder.end().map_err(Error::Encoding)?;

        Ok(Self {
            bytes,
            protected,
            signer,
            payload_item,
            payload,
            signature,
        })
    }

    /// The public key the object claims to be signed by. The claim is
    /// unauthenticated until [`Unverified::verify`] succeeds.
    pub fn claimed_signer(&self) -> &'a [u8; KEY_LEN] {
        self.signer
    }

    /// The payload, unauthenticated until [`Unverified::verify`] succeeds.
    /// It may be read only to decide which key to verify against, and MUST
    /// NOT be acted on before then.
    pub fn payload(&self) -> &'a [u8] {
        self.payload
    }

    /// Accepts the object because its hash is `expected`, without checking
    /// the signature.
    ///
    /// This is sound only if `expected` is itself taken from a verified
    /// object, which then vouches for these bytes: a signed object that
    /// names another by its hash authenticates it.
    pub fn verify_by_digest(self, expected: &[u8; DIGEST_LEN]) -> Result<Verified<'a>, Error> {
        if digest(self.bytes) != *expected {
            return Err(Error::DigestMismatch);
        }
        Ok(Verified {
            bytes: self.bytes,
            signer: self.signer,
            payload: self.payload,
        })
    }

    /// Verifies the signature against `expected_signer` under `context`.
    ///
    /// The object is rejected if it names a different signer, if the key is
    /// not a valid point or has small order, or if the signature does not
    /// verify.
    pub fn verify(
        self,
        context: &[u8],
        expected_signer: &[u8; KEY_LEN],
    ) -> Result<Verified<'a>, Error> {
        if self.signer != expected_signer {
            return Err(Error::WrongSigner);
        }
        let key = VerifyingKey::from_bytes(expected_signer).map_err(|_| Error::InvalidKey)?;
        if key.is_weak() {
            return Err(Error::InvalidKey);
        }

        let mut head = [0u8; 9];
        let head_len = cbor::bytes_head(context.len(), &mut head);
        key.multipart_verify(
            &[
                &SIG_STRUCTURE_PREFIX,
                self.protected,
                &head[..head_len],
                context,
                self.payload_item,
            ],
            &Signature::from_bytes(self.signature),
        )
        .map_err(|_| Error::BadSignature)?;

        Ok(Verified {
            bytes: self.bytes,
            signer: self.signer,
            payload: self.payload,
        })
    }
}

/// A signed object whose signature has been verified.
#[derive(Debug, Clone, Copy)]
pub struct Verified<'a> {
    bytes: &'a [u8],
    signer: &'a [u8; KEY_LEN],
    payload: &'a [u8],
}

impl<'a> Verified<'a> {
    /// The complete signed bytes, as they are stored and forwarded.
    pub fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// The public key that signed the object.
    pub fn signer(&self) -> &'a [u8; KEY_LEN] {
        self.signer
    }

    /// The payload: one deterministically encoded data item.
    pub fn payload(&self) -> &'a [u8] {
        self.payload
    }

    /// The SHA-256 digest of the complete signed bytes.
    pub fn digest(&self) -> [u8; DIGEST_LEN] {
        digest(self.bytes)
    }
}

/// Parses `bytes` and verifies it in one step.
pub fn open<'a>(
    bytes: &'a [u8],
    context: &[u8],
    expected_signer: &[u8; KEY_LEN],
) -> Result<Verified<'a>, Error> {
    Unverified::parse(bytes)?.verify(context, expected_signer)
}
