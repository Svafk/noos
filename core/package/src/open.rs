//! Opening and verifying a package, in the order of PAS-0002, section 7.
//!
//! Verification decides only whether the bytes are acceptable. It calls no
//! model and no tool, and it returns content only once every step has
//! succeeded. Errors name the step and the rule, never content.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem as _, OpModeR};
use pas_journal::chain::{MAX_ENTRY_LEN, Position};
use pas_journal::entry::Body;
use pas_journal::envelope::{self, Unverified};
use pas_journal::journal::{self, verify};
use pas_journal::store::{Index, Store};
use pas_model::{Digest, IntegrityRule, State, StateError};
use sha2::{Digest as _, Sha256};

use crate::format::{
    self, CONTEXT_MANIFEST, Destination, FormatError, HPKE_INFO, Manifest, SectionKind,
};
use crate::records;

/// The SHA-256 of `bytes`.
pub(crate) fn sha256(bytes: &[u8]) -> Digest {
    Digest(Sha256::digest(bytes).into())
}

/// What the verifier knows before it reads the package: its own identity
/// and the trust anchors of the agent. None of this is taken from the
/// package.
#[derive(Debug, Clone, Copy)]
pub struct Expect {
    /// The genesis position of the agent's journal: its identity, its first
    /// writer and its first epoch.
    pub genesis: Position,
    /// The verifier's own identity as a destination.
    pub me: Destination,
    /// The position the journal is known to have reached, from the lease
    /// authority. If given, the package's head must equal it.
    pub known: Option<Position>,
}

/// Why a store of entries in memory could not return one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryTooLong;

impl fmt::Display for EntryTooLong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("entry longer than the buffer")
    }
}

/// The journal section as a read-only store.
struct Entries<'a>(&'a [&'a [u8]]);

impl Store for Entries<'_> {
    type Error = EntryTooLong;

    fn len(&self) -> Result<u64, EntryTooLong> {
        Ok(self.0.len() as u64)
    }

    fn read<'b>(&self, seq: u64, buffer: &'b mut [u8]) -> Result<Option<&'b [u8]>, EntryTooLong> {
        let Some(entry) = usize::try_from(seq).ok().and_then(|seq| self.0.get(seq)) else {
            return Ok(None);
        };
        let target = buffer.get_mut(..entry.len()).ok_or(EntryTooLong)?;
        target.copy_from_slice(entry);
        Ok(Some(target))
    }

    fn append(&mut self, _: u64, _: &[u8], _: &Index) -> Result<(), EntryTooLong> {
        Err(EntryTooLong)
    }
}

/// Why a package was refused. The variants name the step of PAS-0002,
/// section 7, at which it failed, and carry no content of the package.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Step 1: the outer envelope is not of this format.
    Envelope(FormatError),
    /// Step 1: the package is encrypted to another key.
    NotEncryptedForMe,
    /// Step 1: decryption failed.
    Decrypt,
    /// Step 2: the inner file is not of this format.
    Inner(FormatError),
    /// Step 3: the signed manifest is not a signed object of the profile.
    ManifestEnvelope(envelope::Error),
    /// Step 3: the manifest is not of this format.
    Manifest(FormatError),
    /// Step 3: the manifest names another destination.
    NotForMe,
    /// Step 3: the manifest names another agent or another genesis.
    WrongAgent,
    /// Step 3: the package's head is not the position the verifier knows,
    /// behind it or ahead of it.
    HeadMismatch,
    /// Step 4: the sections are not the ones the manifest lists, or not in
    /// order, or a required one is missing.
    Sections,
    /// Step 4: a section does not have the length or digest the manifest
    /// gives.
    Section(SectionKind),
    /// Step 5: the journal does not verify, or does not end at the head.
    Journal(journal::Error<EntryTooLong>),
    /// Step 5: the journal is empty.
    EmptyJournal,
    /// Step 3: the manifest's signature does not verify against the key it
    /// names. Step 6: that key is not the writer of the last entry.
    ManifestSignature,
    /// Step 7: the content of the journal entry at this sequence number is
    /// not a value of the state model.
    Content(u64),
    /// Step 7: the state is not accepted (PAS-0001, section 7); if an
    /// integrity rule is broken, it is named.
    State(Option<IntegrityRule>),
    /// Step 8: the checkpoint entry does not name this state.
    Checkpoint,
    /// Step 9: the state does not agree with the journal; the rule is named
    /// by its number in PAS-0001, section 6.
    Agreement(u8),
    /// Step 10: the artefacts are not exactly the ones the state names.
    Artefacts,
    /// Step 11: the extensions section is not well formed.
    Extensions,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Envelope(_) => f.write_str("not a package envelope of this format"),
            Self::NotEncryptedForMe => f.write_str("package is encrypted to another key"),
            Self::Decrypt => f.write_str("package does not decrypt"),
            Self::Inner(_) => f.write_str("decrypted package is not of this format"),
            Self::ManifestEnvelope(_) => f.write_str("manifest is not a signed object"),
            Self::Manifest(_) => f.write_str("manifest is not of this format"),
            Self::NotForMe => f.write_str("package is sealed for another destination"),
            Self::WrongAgent => f.write_str("package is of another agent or genesis"),
            Self::HeadMismatch => f.write_str("package head is not the known position"),
            Self::Sections => f.write_str("sections do not match the manifest"),
            Self::Section(kind) => write!(f, "section {kind:?} does not match the manifest"),
            Self::Journal(error) => write!(f, "journal: {error}"),
            Self::EmptyJournal => f.write_str("journal is empty"),
            Self::ManifestSignature => f.write_str("manifest is not signed by the last writer"),
            Self::Content(seq) => write!(f, "entry {seq} holds no value of the state model"),
            Self::State(Some(rule)) => write!(f, "state breaks {rule}"),
            Self::State(None) => f.write_str("state is not an accepted state"),
            Self::Checkpoint => f.write_str("checkpoint entry does not name the state"),
            Self::Agreement(rule) => write!(f, "state breaks agreement rule {rule}"),
            Self::Artefacts => f.write_str("artefacts are not the ones the state names"),
            Self::Extensions => f.write_str("extensions section is malformed"),
        }
    }
}

impl core::error::Error for Error {}

/// A verified package. Nothing in it has been acted on.
#[derive(Debug, Clone)]
pub struct Verified {
    /// The manifest.
    pub manifest: Manifest,
    /// The state, accepted under PAS-0001.
    pub state: State,
    /// The signed journal entries, in order.
    pub journal: Vec<Vec<u8>>,
    /// The artefacts, in ascending order of digest.
    pub artefacts: Vec<(Digest, Vec<u8>)>,
    /// The extensions, in ascending order of name. Their content has not
    /// been interpreted and is not part of the state.
    pub extensions: Vec<(String, Vec<u8>)>,
}

/// Decrypts the outer envelope with the verifier's X25519 private key and
/// returns the inner file. `public` must be the key that belongs to
/// `secret`.
pub fn decrypt(bytes: &[u8], public: &[u8; 32], secret: &[u8; 32]) -> Result<Vec<u8>, Error> {
    let outer = format::decode_outer(bytes).map_err(Error::Envelope)?;
    if outer.recipient != *public {
        return Err(Error::NotEncryptedForMe);
    }
    let secret = <X25519HkdfSha256 as hpke::Kem>::PrivateKey::from_bytes(secret)
        .map_err(|_| Error::Decrypt)?;
    let encapped = <X25519HkdfSha256 as hpke::Kem>::EncappedKey::from_bytes(outer.encapped)
        .map_err(|_| Error::Decrypt)?;
    let header = format::encode_header(&outer.recipient, outer.encapped);
    hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
        &OpModeR::Base,
        &secret,
        &encapped,
        HPKE_INFO,
        outer.ciphertext,
        &header,
    )
    .map_err(|_| Error::Decrypt)
}

/// The X25519 public key that belongs to a private key.
pub fn public_key(secret: &[u8; 32]) -> Result<[u8; 32], Error> {
    use hpke::Serializable as _;
    let secret = <X25519HkdfSha256 as hpke::Kem>::PrivateKey::from_bytes(secret)
        .map_err(|_| Error::Decrypt)?;
    let public = X25519HkdfSha256::sk_to_pk(&secret);
    let bytes = public.to_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Opens a package: decrypts it with the verifier's private key and
/// verifies the inner file.
pub fn open(bytes: &[u8], secret: &[u8; 32], expect: &Expect) -> Result<Verified, Error> {
    let inner = decrypt(bytes, &expect.me.encryption, secret)?;
    verify_inner(&inner, expect)
}

/// Verifies a decrypted inner file, steps 2 to 11 of PAS-0002, section 7.
pub fn verify_inner(bytes: &[u8], expect: &Expect) -> Result<Verified, Error> {
    // 2. The inner file.
    let inner = format::decode_inner(bytes).map_err(Error::Inner)?;

    // 3. The manifest: its members, then its signature by the key it names.
    //    Whether that key wrote the last entry is step 6.
    let unverified = Unverified::parse(inner.signed_manifest).map_err(Error::ManifestEnvelope)?;
    let manifest_payload = unverified_payload(inner.signed_manifest)?;
    let manifest = format::decode_manifest(manifest_payload).map_err(Error::Manifest)?;
    if manifest.destination != expect.me {
        return Err(Error::NotForMe);
    }
    let genesis = expect.genesis;
    if manifest.journal != genesis.journal
        || manifest.genesis_writer != genesis.writer
        || manifest.genesis_epoch != genesis.epoch
        || manifest.head.journal != genesis.journal
    {
        return Err(Error::WrongAgent);
    }
    if expect.known.is_some_and(|known| known != manifest.head) {
        return Err(Error::HeadMismatch);
    }
    let manifest_signer = *unverified.claimed_signer();
    unverified
        .verify(CONTEXT_MANIFEST, &manifest_signer)
        .map_err(|_| Error::ManifestSignature)?;

    // 4. The sections.
    if inner.sections.len() != manifest.sections.len()
        || !manifest.sections.windows(2).all(|w| w[0].kind < w[1].kind)
        || manifest.sections.first().map(|s| s.kind) != Some(SectionKind::State)
        || manifest.sections.get(1).map(|s| s.kind) != Some(SectionKind::Journal)
    {
        return Err(Error::Sections);
    }
    let section = |kind: SectionKind| -> Result<Option<&[u8]>, Error> {
        let Some(index) = manifest.sections.iter().position(|s| s.kind == kind) else {
            return Ok(None);
        };
        let listed = manifest.sections[index];
        let bytes = inner.sections[index];
        if bytes.len() as u64 != listed.length || sha256(bytes) != listed.digest {
            return Err(Error::Section(kind));
        }
        Ok(Some(bytes))
    };
    let state_bytes = section(SectionKind::State)?.ok_or(Error::Sections)?;
    let journal_bytes = section(SectionKind::Journal)?.ok_or(Error::Sections)?;
    let artefacts_bytes = section(SectionKind::Artefacts)?;
    let extensions_bytes = section(SectionKind::Extensions)?;

    // 5. The journal, from genesis to exactly the head.
    let entries = format::decode_byte_list(journal_bytes)
        .map_err(|_| Error::Section(SectionKind::Journal))?;
    if entries.is_empty() {
        return Err(Error::EmptyJournal);
    }
    let store = Entries(&entries);
    let mut buffer = vec![0u8; MAX_ENTRY_LEN];
    let reached =
        verify(&store, genesis, Some(&manifest.head), &mut buffer).map_err(Error::Journal)?;
    if reached != manifest.head {
        return Err(Error::Journal(journal::Error::Diverged {
            seq: reached.seq,
        }));
    }

    let mut position = genesis;
    let mut sealed_entries = Vec::with_capacity(entries.len());
    for (seq, bytes) in (0u64..).zip(&entries) {
        sealed_entries.push(
            position
                .accept(bytes)
                .map_err(|error| Error::Journal(journal::Error::Chain { seq, error }))?,
        );
    }

    // 6. The manifest was signed by the writer of the last entry.
    if sealed_entries.last().map(|sealed| sealed.writer) != Some(manifest_signer) {
        return Err(Error::ManifestSignature);
    }

    // 7. The content of every entry, then the state.
    let mut decoded = Vec::with_capacity(entries.len());
    let mut checkpoint_names = None;
    for (seq, sealed) in (0u64..).zip(&sealed_entries) {
        if seq == manifest.checkpoint
            && let Body::Checkpoint { state } = sealed.entry.body
        {
            checkpoint_names = Some(state);
        }
        decoded.push(records::decode(sealed).map_err(|_| Error::Content(seq))?);
    }
    let state = State::from_bytes(state_bytes).map_err(|error| {
        Error::State(match error {
            StateError::Invalid(rule) => Some(rule),
            _ => None,
        })
    })?;

    // 8. The checkpoint names this state, captured at the entry before it.
    if checkpoint_names != Some(sha256(state_bytes))
        || state.as_of.0.checked_add(1) != Some(manifest.checkpoint)
    {
        return Err(Error::Checkpoint);
    }

    // 9. The state agrees with the journal.
    state
        .agrees_with(&records::records(&decoded))
        .map_err(|rule| Error::Agreement(rule.number()))?;

    // 10. The artefacts are exactly the ones the state names.
    let artefacts = match artefacts_bytes {
        None => Vec::new(),
        Some(bytes) => format::decode_artefacts(bytes).map_err(|_| Error::Artefacts)?,
    };
    let named = &state.world.artefacts;
    if artefacts.len() != named.len()
        || !artefacts.windows(2).all(|w| w[0].0 < w[1].0)
        || !artefacts
            .iter()
            .zip(named)
            .all(|((digest, content), reference)| {
                *digest == reference.digest
                    && sha256(content) == *digest
                    && content.len() as u64 == reference.size
            })
    {
        return Err(Error::Artefacts);
    }

    // 11. Extensions are carried, not read.
    let extensions = match extensions_bytes {
        None => Vec::new(),
        Some(bytes) => format::decode_extensions(bytes).map_err(|_| Error::Extensions)?,
    };
    if !extensions.windows(2).all(|w| w[0].0 < w[1].0) {
        return Err(Error::Extensions);
    }

    Ok(Verified {
        manifest,
        state,
        journal: entries.iter().map(|entry| entry.to_vec()).collect(),
        artefacts: artefacts
            .into_iter()
            .map(|(digest, content)| (digest, content.to_vec()))
            .collect(),
        extensions: extensions
            .into_iter()
            .map(|(name, content)| (name, content.to_vec()))
            .collect(),
    })
}

/// The payload of a signed object whose structure has been checked, before
/// its signature is.
fn unverified_payload(signed: &[u8]) -> Result<&[u8], Error> {
    // The envelope keeps the payload private until it is verified; read it
    // from the structure, which `Unverified::parse` has already accepted:
    // [protected, unprotected, payload, signature].
    let mut d = pas_cbor::Decoder::new(signed);
    let read = |d: &mut pas_cbor::Decoder<'_>| -> Result<(), pas_cbor::Error> {
        d.array()?;
        d.bytes()?;
        d.map()?;
        Ok(())
    };
    read(&mut d).map_err(|_| Error::Manifest(FormatError::Members))?;
    d.bytes()
        .map_err(|error| Error::Manifest(FormatError::Encoding(error)))
}
