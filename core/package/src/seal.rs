//! Building a package for one destination.

use alloc::vec::Vec;

use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::rand_core::CryptoRng;
use hpke::{Deserializable, OpModeS, Serializable};
use pas_journal::chain::{MAX_ENTRY_LEN, Position};
use pas_journal::envelope::{self, Signer};
use pas_model::Digest;

use crate::format::{
    self, CONTEXT_MANIFEST, Destination, HPKE_INFO, Manifest, PACKAGE_ID_LEN, SectionEntry,
    SectionKind,
};
use crate::open::{self, Expect, sha256};

/// What goes into a package.
#[derive(Debug, Clone, Copy)]
pub struct Contents<'a> {
    /// The genesis position of the journal.
    pub genesis: Position,
    /// The encoded state (PAS-0001), as named by the checkpoint entry.
    pub state: &'a [u8],
    /// The sequence number of the checkpoint entry that names the state.
    pub checkpoint: u64,
    /// Every signed journal entry, from the first.
    pub journal: &'a [&'a [u8]],
    /// The artefacts the state names, in ascending order of digest.
    pub artefacts: &'a [(Digest, &'a [u8])],
    /// Extensions, in ascending order of name. A verifier carries them and
    /// never reads them as state.
    pub extensions: &'a [(&'a str, &'a [u8])],
    /// The packer's clock, milliseconds since 1970.
    pub created_at: u64,
}

/// Why a package could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The contents would not verify; the step of PAS-0002, section 6, is
    /// named. Nothing is sealed that the destination would refuse.
    Invalid(open::Error),
    /// The signer failed.
    Signer,
    /// Encryption failed, or the destination's key is not a valid X25519
    /// key.
    Encrypt,
}

/// Builds a package of `contents` for `destination`, signed by `signer`,
/// which must be the writer of the last journal entry.
///
/// The package is verified as the destination will verify it before it is
/// encrypted. `rng` supplies the package identifier and the HPKE ephemeral
/// key.
pub fn seal<S: Signer + ?Sized>(
    contents: &Contents<'_>,
    signer: &S,
    destination: &Destination,
    rng: &mut impl CryptoRng,
) -> Result<Vec<u8>, Error> {
    let inner = build_inner(contents, signer, destination, rng)?;
    encrypt(&inner, &destination.encryption, rng)
}

/// Builds and checks the inner file, without encrypting it.
pub fn build_inner<S: Signer + ?Sized>(
    contents: &Contents<'_>,
    signer: &S,
    destination: &Destination,
    rng: &mut impl CryptoRng,
) -> Result<Vec<u8>, Error> {
    let journal = format::encode_byte_list(contents.journal);
    let mut sections: Vec<(SectionKind, Vec<u8>)> = Vec::new();
    sections.push((SectionKind::State, contents.state.to_vec()));
    sections.push((SectionKind::Journal, journal));
    if !contents.artefacts.is_empty() {
        sections.push((
            SectionKind::Artefacts,
            format::encode_artefacts(contents.artefacts),
        ));
    }
    if !contents.extensions.is_empty() {
        sections.push((
            SectionKind::Extensions,
            format::encode_extensions(contents.extensions),
        ));
    }

    let head = head_of(contents)?;
    let mut package_id = [0u8; PACKAGE_ID_LEN];
    rng.fill_bytes(&mut package_id);
    let manifest = Manifest {
        journal: contents.genesis.journal,
        genesis_writer: contents.genesis.writer,
        genesis_epoch: contents.genesis.epoch,
        head,
        destination: *destination,
        package_id,
        created_at: contents.created_at,
        checkpoint: contents.checkpoint,
        sections: sections
            .iter()
            .map(|(kind, bytes)| SectionEntry {
                kind: *kind,
                length: bytes.len() as u64,
                digest: sha256(bytes),
            })
            .collect(),
    };
    let payload = format::encode_manifest(&manifest);
    let mut signed = alloc::vec![0u8; envelope::signed_len(payload.len()).ok_or(Error::Signer)?];
    let length = envelope::sign(signer, CONTEXT_MANIFEST, &payload, &mut signed)
        .map_err(|_| Error::Signer)?;
    signed.truncate(length);

    let parts: Vec<&[u8]> = sections.iter().map(|(_, bytes)| bytes.as_slice()).collect();
    let inner = format::encode_inner(&signed, &parts);

    let expect = Expect {
        genesis: contents.genesis,
        me: *destination,
        known: None,
    };
    open::verify_inner(&inner, &expect).map_err(Error::Invalid)?;
    Ok(inner)
}

/// The position after the last journal entry.
fn head_of(contents: &Contents<'_>) -> Result<Position, Error> {
    let mut position = contents.genesis;
    for (seq, bytes) in (0u64..).zip(contents.journal) {
        if bytes.len() > MAX_ENTRY_LEN {
            return Err(Error::Invalid(open::Error::Journal(
                pas_journal::journal::Error::Chain {
                    seq,
                    error: pas_journal::chain::Error::TooLarge,
                },
            )));
        }
        position.accept(bytes).map_err(|error| {
            Error::Invalid(open::Error::Journal(pas_journal::journal::Error::Chain {
                seq,
                error,
            }))
        })?;
    }
    Ok(position)
}

/// Encrypts an inner file to `recipient` and wraps it in the outer
/// envelope.
pub fn encrypt(
    inner: &[u8],
    recipient: &[u8; 32],
    rng: &mut impl CryptoRng,
) -> Result<Vec<u8>, Error> {
    let public = <X25519HkdfSha256 as hpke::Kem>::PublicKey::from_bytes(recipient)
        .map_err(|_| Error::Encrypt)?;
    // The encapsulated key is part of the associated data, so it is
    // produced first and the inner file is sealed under it.
    let (encapped, mut context) = hpke::setup_sender_with_rng::<
        ChaCha20Poly1305,
        HkdfSha256,
        X25519HkdfSha256,
    >(&OpModeS::Base, &public, HPKE_INFO, rng)
    .map_err(|_| Error::Encrypt)?;
    let encapped = encapped.to_bytes();
    let header = format::encode_header(recipient, &encapped);
    let ciphertext = context.seal(inner, &header).map_err(|_| Error::Encrypt)?;
    Ok(format::encode_outer(recipient, &encapped, &ciphertext))
}
