//! A verifier of PAS packages written from `specification/PAS-0002.md`.
//!
//! It does not use `pas-package`, the reference packer and verifier: it
//! decodes the envelope, the inner file and the manifest itself, and runs
//! the steps of PAS-0002, section 7, in their order. For what PAS-0002
//! defers to other documents it uses their implementations: the signed
//! object profile and the chain of `journal.md` (steps 3 and 5) from
//! `pas-journal`, and the state and its agreement with the journal of
//! PAS-0001 (steps 7 and 9) from `pas-model`.
//!
//! A refusal names the step and the rule, never content of the package.

use std::fmt;

use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem as _, OpModeR, Serializable};
use pas_cbor::Decoder;
use pas_journal::chain::Position;
use pas_journal::entry::{Body, Sealed};
use pas_journal::envelope::Unverified;
use pas_model::authority::Grant;
use pas_model::effect::{Message, ToolCall, ToolResult};
use pas_model::memory::Fact;
use pas_model::{
    AgentId, Digest, EffectClass, IdempotencyKey, JournalSeq, Record, State, decode_strict,
};
use sha2::{Digest as _, Sha256};

/// The format version of the outer envelope, the inner file and the
/// manifest (sections 3 to 5).
const VERSION: u64 = 0;
/// HPKE `info` (section 3).
const INFO: &[u8] = b"pas.package.v0";
/// The context label of the manifest's signature (section 5).
const MANIFEST_CONTEXT: &[u8] = b"pas.package.manifest.v0";

const STATE: u64 = 0;
const JOURNAL: u64 = 1;
const ARTEFACTS: u64 = 2;
const EXTENSIONS: u64 = 3;

/// What the verifier knows before it reads a package (section 7).
#[derive(Debug, Clone, Copy)]
pub struct Anchors {
    /// The agent the journal belongs to.
    pub agent: [u8; 32],
    /// The public key of the journal's first writer.
    pub writer: [u8; 32],
    /// The first epoch.
    pub epoch: u64,
    /// The lease authority's public key, needed only for a journal with
    /// certified transfers.
    pub authority: Option<[u8; 32]>,
    /// The Ed25519 key the verifier will write the journal with.
    pub signing: [u8; 32],
    /// The verifier's X25519 private key.
    pub secret: [u8; 32],
    /// The position the journal is known to have reached: `seq`, `prev`,
    /// `epoch` and `writer`, from the lease authority.
    pub known: Option<Head>,
}

/// A position as the manifest gives it (section 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Head {
    /// The number of entries.
    pub seq: u64,
    /// The SHA-256 of the last entry.
    pub prev: [u8; 32],
    /// The epoch after the last entry.
    pub epoch: u64,
    /// The writer of that epoch.
    pub writer: [u8; 32],
}

/// Why a package was refused: the step of section 7 and the rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    /// The step, 1 to 11.
    pub step: u8,
    /// The rule that failed, in a few words.
    pub rule: &'static str,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "refused at step {}: {}", self.step, self.rule)
    }
}

impl std::error::Error for Refusal {}

const fn refuse(step: u8, rule: &'static str) -> Refusal {
    Refusal { step, rule }
}

/// An accepted package. Nothing in it has been acted on.
#[derive(Debug, Clone)]
pub struct Accepted {
    /// The package identifier.
    pub id: [u8; 16],
    /// The head the journal reaches.
    pub head: Head,
    /// The state, accepted under PAS-0001.
    pub state: State,
    /// The number of journal entries.
    pub entries: usize,
    /// The number of artefacts.
    pub artefacts: usize,
    /// The extensions, by name, carried and not read.
    pub extensions: Vec<(String, Vec<u8>)>,
}

/// The manifest's payload (section 5).
struct Manifest {
    agent: [u8; 32],
    genesis_writer: [u8; 32],
    genesis_epoch: u64,
    head: Head,
    signing: [u8; 32],
    encryption: [u8; 32],
    id: [u8; 16],
    checkpoint: u64,
    sections: Vec<(u64, u64, [u8; 32])>,
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// The X25519 public key of a private key.
pub fn public_key(secret: &[u8; 32]) -> Option<[u8; 32]> {
    let secret = <X25519HkdfSha256 as hpke::Kem>::PrivateKey::from_bytes(secret).ok()?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&X25519HkdfSha256::sk_to_pk(&secret).to_bytes());
    Some(out)
}

/// Verifies `bytes` as a package for the destination `anchors` describes.
pub fn verify(bytes: &[u8], anchors: &Anchors) -> Result<Accepted, Refusal> {
    // 1. Envelope.
    let envelope = |_| refuse(1, "not a package envelope of version 0");
    pas_cbor::validate(bytes).map_err(envelope)?;
    let mut d = Decoder::new(bytes);
    if d.array().map_err(envelope)? != 4 || d.u64().map_err(envelope)? != VERSION {
        return Err(refuse(1, "not a package envelope of version 0"));
    }
    let recipient = *d.bytes_exact::<32>().map_err(envelope)?;
    let enc = *d.bytes_exact::<32>().map_err(envelope)?;
    let ciphertext = d.bytes().map_err(envelope)?;
    d.end().map_err(envelope)?;
    let mine = public_key(&anchors.secret).ok_or(refuse(1, "the private key is not valid"))?;
    if recipient != mine {
        return Err(refuse(1, "encrypted to another key"));
    }
    let mut aad = Vec::with_capacity(70);
    aad.extend_from_slice(&[0x83, 0x00, 0x58, 0x20]);
    aad.extend_from_slice(&recipient);
    aad.extend_from_slice(&[0x58, 0x20]);
    aad.extend_from_slice(&enc);
    let undecryptable = |_| refuse(1, "does not decrypt");
    let secret = <X25519HkdfSha256 as hpke::Kem>::PrivateKey::from_bytes(&anchors.secret)
        .map_err(undecryptable)?;
    let encapped =
        <X25519HkdfSha256 as hpke::Kem>::EncappedKey::from_bytes(&enc).map_err(undecryptable)?;
    let inner = hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
        &OpModeR::Base,
        &secret,
        &encapped,
        INFO,
        ciphertext,
        &aad,
    )
    .map_err(undecryptable)?;

    // 2. Inner file.
    let malformed = |_| refuse(2, "not an inner file of version 0");
    pas_cbor::validate(&inner).map_err(malformed)?;
    let mut d = Decoder::new(&inner);
    if d.array().map_err(malformed)? != 3 || d.u64().map_err(malformed)? != VERSION {
        return Err(refuse(2, "not an inner file of version 0"));
    }
    let signed_manifest = d.bytes().map_err(malformed)?;
    let count = d.array().map_err(malformed)?;
    let mut sections = Vec::new();
    for _ in 0..count {
        sections.push(d.bytes().map_err(malformed)?);
    }
    d.end().map_err(malformed)?;

    // 3. Manifest.
    let unverified =
        Unverified::parse(signed_manifest).map_err(|_| refuse(3, "not a signed object"))?;
    let manifest = decode_manifest(unverified.payload())
        .ok_or(refuse(3, "the payload is not a manifest of version 0"))?;
    if manifest.signing != anchors.signing || manifest.encryption != mine {
        return Err(refuse(3, "sealed for another destination"));
    }
    if manifest.agent != anchors.agent
        || manifest.genesis_writer != anchors.writer
        || manifest.genesis_epoch != anchors.epoch
    {
        return Err(refuse(3, "of another agent or genesis"));
    }
    if anchors.known.is_some_and(|known| known != manifest.head) {
        return Err(refuse(3, "the head is not the known position"));
    }
    let signer = *unverified.claimed_signer();
    unverified
        .verify(MANIFEST_CONTEXT, &signer)
        .map_err(|_| refuse(3, "the signature does not verify"))?;

    // 4. Sections.
    let kinds: Vec<u64> = manifest.sections.iter().map(|s| s.0).collect();
    if sections.len() != kinds.len()
        || !kinds.windows(2).all(|w| w[0] < w[1])
        || kinds.get(..2) != Some(&[STATE, JOURNAL][..])
        || kinds.iter().any(|&kind| kind > EXTENSIONS)
    {
        return Err(refuse(4, "the sections are not the ones listed"));
    }
    for (bytes, (_, length, digest)) in sections.iter().zip(&manifest.sections) {
        if bytes.len() as u64 != *length || sha256(bytes) != *digest {
            return Err(refuse(4, "a section's length or digest differs"));
        }
    }
    let section = |kind: u64| kinds.iter().position(|&k| k == kind).map(|i| sections[i]);
    let state_bytes = sections[0];

    // 5. Journal.
    let not_a_journal = |_| refuse(5, "the journal section is not a list of entries");
    let entries = byte_list(sections[1]).map_err(not_a_journal)?;
    if entries.is_empty() {
        return Err(refuse(5, "the journal is empty"));
    }
    let mut position = Position::genesis(AgentId(anchors.agent), anchors.writer, anchors.epoch);
    if let Some(authority) = anchors.authority {
        position = position.with_authority(authority);
    }
    let mut sealed = Vec::with_capacity(entries.len());
    for bytes in &entries {
        sealed.push(
            position
                .accept(bytes)
                .map_err(|_| refuse(5, "an entry does not continue the journal"))?,
        );
    }
    let reached = Head {
        seq: position.seq,
        prev: position.prev.0,
        epoch: position.epoch,
        writer: position.writer,
    };
    if reached != manifest.head {
        return Err(refuse(5, "the journal does not end at the head"));
    }

    // 6. Signer.
    if sealed.last().map(|entry| entry.writer) != Some(signer) {
        return Err(refuse(6, "the manifest is not signed by the last writer"));
    }

    // 7. Content and state.
    let mut contents = Vec::with_capacity(sealed.len());
    for entry in &sealed {
        contents.push(content(entry).ok_or(refuse(7, "an entry holds no value of the model"))?);
    }
    let state =
        State::from_bytes(state_bytes).map_err(|_| refuse(7, "the state is not accepted"))?;

    // 8. Checkpoint.
    let named = usize::try_from(manifest.checkpoint)
        .ok()
        .and_then(|seq| sealed.get(seq))
        .and_then(|entry| match entry.entry.body {
            Body::Checkpoint { state } => Some(state),
            _ => None,
        });
    if named != Some(Digest(sha256(state_bytes)))
        || state.as_of.0.checked_add(1) != Some(manifest.checkpoint)
    {
        return Err(refuse(8, "the checkpoint does not name the state"));
    }

    // 9. Agreement.
    let records: Vec<Record<'_>> = contents.iter().map(Content::record).collect();
    state
        .agrees_with(&records)
        .map_err(|_| refuse(9, "the state does not agree with the journal"))?;

    // 10. Artefacts.
    let wrong_artefacts = refuse(10, "the artefacts are not the ones the state names");
    let artefacts = match section(ARTEFACTS) {
        None => Vec::new(),
        Some(bytes) => pairs::<32>(bytes).ok_or(wrong_artefacts)?,
    };
    let named = &state.world.artefacts;
    if artefacts.len() != named.len()
        || !artefacts
            .iter()
            .zip(named)
            .all(|((digest, content), named)| {
                *digest == named.digest.0
                    && sha256(content) == *digest
                    && content.len() as u64 == named.size
            })
    {
        return Err(wrong_artefacts);
    }

    // 11. Extensions.
    let extensions = match section(EXTENSIONS) {
        None => Vec::new(),
        Some(bytes) => extensions(bytes).ok_or(refuse(11, "the extensions are malformed"))?,
    };

    Ok(Accepted {
        id: manifest.id,
        head: reached,
        state,
        entries: entries.len(),
        artefacts: artefacts.len(),
        extensions,
    })
}

/// The manifest's payload: a map with the members 0 to 9 (section 5).
fn decode_manifest(payload: &[u8]) -> Option<Manifest> {
    pas_cbor::validate(payload).ok()?;
    let mut d = Decoder::new(payload);
    if d.map().ok()? != 10 {
        return None;
    }
    let mut key = 0;
    let mut next = |d: &mut Decoder<'_>| {
        let found = d.u64().ok()?;
        key += 1;
        (found == key - 1).then_some(())
    };
    next(&mut d)?;
    if d.u64().ok()? != VERSION {
        return None;
    }
    next(&mut d)?;
    let agent = *d.bytes_exact::<32>().ok()?;
    next(&mut d)?;
    let genesis_writer = *d.bytes_exact::<32>().ok()?;
    next(&mut d)?;
    let genesis_epoch = d.u64().ok()?;
    next(&mut d)?;
    if d.array().ok()? != 4 {
        return None;
    }
    let head = Head {
        seq: d.u64().ok()?,
        prev: *d.bytes_exact::<32>().ok()?,
        epoch: d.u64().ok()?,
        writer: *d.bytes_exact::<32>().ok()?,
    };
    next(&mut d)?;
    if d.array().ok()? != 2 {
        return None;
    }
    let signing = *d.bytes_exact::<32>().ok()?;
    let encryption = *d.bytes_exact::<32>().ok()?;
    next(&mut d)?;
    let id = *d.bytes_exact::<16>().ok()?;
    next(&mut d)?;
    d.u64().ok()?;
    next(&mut d)?;
    let checkpoint = d.u64().ok()?;
    next(&mut d)?;
    let count = d.array().ok()?;
    let mut sections = Vec::new();
    for _ in 0..count {
        if d.array().ok()? != 3 {
            return None;
        }
        sections.push((d.u64().ok()?, d.u64().ok()?, *d.bytes_exact::<32>().ok()?));
    }
    d.end().ok()?;
    Some(Manifest {
        agent,
        genesis_writer,
        genesis_epoch,
        head,
        signing,
        encryption,
        id,
        checkpoint,
        sections,
    })
}

/// `[* bstr]`.
fn byte_list(bytes: &[u8]) -> Result<Vec<&[u8]>, pas_cbor::Error> {
    pas_cbor::validate(bytes)?;
    let mut d = Decoder::new(bytes);
    let count = d.array()?;
    let mut out = Vec::new();
    for _ in 0..count {
        out.push(d.bytes()?);
    }
    d.end()?;
    Ok(out)
}

/// `[* [bstr .size N, bstr]]`, in ascending order of the first member.
fn pairs<const N: usize>(bytes: &[u8]) -> Option<Vec<([u8; N], &[u8])>> {
    pas_cbor::validate(bytes).ok()?;
    let mut d = Decoder::new(bytes);
    let count = d.array().ok()?;
    let mut out: Vec<([u8; N], &[u8])> = Vec::new();
    for _ in 0..count {
        if d.array().ok()? != 2 {
            return None;
        }
        let key = *d.bytes_exact::<N>().ok()?;
        if out.last().is_some_and(|(last, _)| *last >= key) {
            return None;
        }
        out.push((key, d.bytes().ok()?));
    }
    d.end().ok()?;
    Some(out)
}

/// `[* [text, bstr]]`, in strictly ascending order of name.
fn extensions(bytes: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    pas_cbor::validate(bytes).ok()?;
    let mut d = Decoder::new(bytes);
    let count = d.array().ok()?;
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    for _ in 0..count {
        if d.array().ok()? != 2 {
            return None;
        }
        let name = d.str().ok()?;
        if out.last().is_some_and(|(last, _)| last.as_str() >= name) {
            return None;
        }
        out.push((name.to_owned(), d.bytes().ok()?.to_vec()));
    }
    d.end().ok()?;
    Some(out)
}

/// The content of one journal entry, as the state model reads it.
enum Content {
    Message(Message),
    Intent {
        key: IdempotencyKey,
        class: EffectClass,
        call: ToolCall,
    },
    Result {
        key: IdempotencyKey,
        intent: u64,
        result: ToolResult,
    },
    Fact(Fact),
    Grant(Grant),
    Other,
}

impl Content {
    fn record(&self) -> Record<'_> {
        match self {
            Self::Message(message) => Record::Message(message),
            Self::Intent { key, class, call } => Record::Intent {
                key: *key,
                class: *class,
                call,
            },
            Self::Result {
                key,
                intent,
                result,
            } => Record::Result {
                key: *key,
                intent: JournalSeq(*intent),
                result,
            },
            Self::Fact(fact) => Record::Fact(fact),
            Self::Grant(grant) => Record::Grant(grant),
            Self::Other => Record::Other,
        }
    }
}

/// Step 7 for one entry: its content is the one encoding of a value of
/// PAS-0001, and a schema declaration names the version read here.
fn content(entry: &Sealed<'_>) -> Option<Content> {
    Some(match entry.entry.body {
        Body::Message(bytes) => Content::Message(decode_strict(bytes).ok()?),
        Body::ActionIntent { key, class, call } => Content::Intent {
            key,
            class,
            call: decode_strict(call).ok()?,
        },
        Body::ActionResult {
            key,
            intent,
            result,
            ..
        } => Content::Result {
            key,
            intent,
            result: decode_strict(result).ok()?,
        },
        Body::MemoryFact(bytes) => Content::Fact(decode_strict(bytes).ok()?),
        Body::Grant(bytes) => Content::Grant(decode_strict(bytes).ok()?),
        Body::SchemaDeclaration { model } => {
            if model != u64::from(pas_model::SCHEMA_VERSION) {
                return None;
            }
            Content::Other
        }
        Body::LeaseTransfer { .. } | Body::CertifiedTransfer { .. } | Body::Checkpoint { .. } => {
            Content::Other
        }
    })
}
