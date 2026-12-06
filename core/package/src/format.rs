//! The bytes of a package: the outer envelope, the inner file, the
//! manifest and the sections. Specified in `specification/PAS-0002.md`.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use pas_cbor::{Decoder, Encoder, Error as CborError, Kind};
use pas_journal::chain::Position;
use pas_model::{AgentId, Digest};

/// The version of the package format this crate reads and writes.
pub const FORMAT_VERSION: u64 = 0;

/// The HPKE `info` string.
pub const HPKE_INFO: &[u8] = b"pas.package.v0";

/// The context label under which the manifest is signed.
pub const CONTEXT_MANIFEST: &[u8] = b"pas.package.manifest.v0";

/// The length of an X25519 public key, and of the HPKE encapsulated key.
pub const X25519_LEN: usize = 32;

/// The length of a package identifier.
pub const PACKAGE_ID_LEN: usize = 16;

/// The kind of a section. Sections appear in ascending order of kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SectionKind {
    /// The state of the agent (PAS-0001). Required.
    State,
    /// The signed journal entries from the first. Required.
    Journal,
    /// The binary content the state names by digest. Optional.
    Artefacts,
    /// Content that no verifier interprets as state. Optional.
    Extensions,
}

impl SectionKind {
    /// The code of the kind in the manifest.
    pub const fn code(self) -> u64 {
        match self {
            SectionKind::State => 0,
            SectionKind::Journal => 1,
            SectionKind::Artefacts => 2,
            SectionKind::Extensions => 3,
        }
    }

    /// The kind with the given code.
    pub const fn from_code(code: u64) -> Option<Self> {
        Some(match code {
            0 => SectionKind::State,
            1 => SectionKind::Journal,
            2 => SectionKind::Artefacts,
            3 => SectionKind::Extensions,
            _ => return None,
        })
    }
}

/// What the manifest says about one section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectionEntry {
    /// The kind of the section.
    pub kind: SectionKind,
    /// The length of the section's bytes.
    pub length: u64,
    /// The SHA-256 of the section's bytes.
    pub digest: Digest,
}

/// The party a package is sealed for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Destination {
    /// The Ed25519 public key the destination will write the journal with.
    pub signing: [u8; 32],
    /// The X25519 public key the package is encrypted to.
    pub encryption: [u8; X25519_LEN],
}

/// The manifest: what the package holds, for whom, and where the journal
/// stands. It is signed by the writer of the last journal entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// The agent the journal belongs to.
    pub journal: AgentId,
    /// The first writer of the journal.
    pub genesis_writer: [u8; 32],
    /// The first epoch of the journal.
    pub genesis_epoch: u64,
    /// The position after the last journal entry in the package.
    pub head: Position,
    /// The party the package is sealed for.
    pub destination: Destination,
    /// A random identifier of this package.
    pub package_id: [u8; PACKAGE_ID_LEN],
    /// The packer's clock, milliseconds since 1970. Informational.
    pub created_at: u64,
    /// The sequence number of the checkpoint entry that names the digest of
    /// the state.
    pub checkpoint: u64,
    /// The sections, in ascending order of kind.
    pub sections: Vec<SectionEntry>,
}

/// Why bytes are not a package of this format. Carries no content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatError {
    /// The bytes are not deterministic CBOR of the expected shape.
    Encoding(CborError),
    /// A map does not have exactly the expected members.
    Members,
    /// A format version other than [`FORMAT_VERSION`].
    Version(u64),
    /// A section kind that is not defined.
    UnknownSection(u64),
}

impl From<CborError> for FormatError {
    fn from(error: CborError) -> Self {
        Self::Encoding(error)
    }
}

/// A writer that grows as needed.
pub(crate) struct Out {
    bytes: Vec<u8>,
}

impl Out {
    pub(crate) fn new() -> Self {
        Self { bytes: Vec::new() }
    }

    /// Runs `write` against an encoder over a buffer large enough for
    /// `extra` more bytes, and keeps what it wrote.
    fn put(&mut self, extra: usize, write: impl FnOnce(&mut Encoder<'_>) -> Result<(), CborError>) {
        let mut buffer = vec![0u8; extra];
        let mut encoder = Encoder::new(&mut buffer);
        match write(&mut encoder) {
            Ok(()) => {}
            // The buffer is sized for the item, so it cannot be too small.
            Err(_) => unreachable!("encoding into a buffer sized for the item failed"),
        }
        let length = encoder.len();
        self.bytes.extend_from_slice(&buffer[..length]);
    }

    pub(crate) fn uint(&mut self, value: u64) {
        self.put(9, |e| e.u64(value));
    }

    pub(crate) fn bytes(&mut self, value: &[u8]) {
        self.put(value.len() + 9, |e| e.bytes(value));
    }

    pub(crate) fn text(&mut self, value: &str) {
        self.put(value.len() + 9, |e| e.str(value));
    }

    pub(crate) fn array(&mut self, count: usize) {
        self.put(9, |e| e.array(count as u64));
    }

    pub(crate) fn map(&mut self, count: usize) {
        self.put(9, |e| e.map(count as u64));
    }

    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

/// Encodes a manifest.
pub fn encode_manifest(manifest: &Manifest) -> Vec<u8> {
    let mut out = Out::new();
    out.map(10);
    out.uint(0);
    out.uint(FORMAT_VERSION);
    out.uint(1);
    out.bytes(&manifest.journal.0);
    out.uint(2);
    out.bytes(&manifest.genesis_writer);
    out.uint(3);
    out.uint(manifest.genesis_epoch);
    out.uint(4);
    out.array(4);
    out.uint(manifest.head.seq);
    out.bytes(&manifest.head.prev.0);
    out.uint(manifest.head.epoch);
    out.bytes(&manifest.head.writer);
    out.uint(5);
    out.array(2);
    out.bytes(&manifest.destination.signing);
    out.bytes(&manifest.destination.encryption);
    out.uint(6);
    out.bytes(&manifest.package_id);
    out.uint(7);
    out.uint(manifest.created_at);
    out.uint(8);
    out.uint(manifest.checkpoint);
    out.uint(9);
    out.array(manifest.sections.len());
    for section in &manifest.sections {
        out.array(3);
        out.uint(section.kind.code());
        out.uint(section.length);
        out.bytes(&section.digest.0);
    }
    out.into_bytes()
}

fn key(d: &mut Decoder<'_>, expected: u64) -> Result<(), FormatError> {
    match d.u64() {
        Ok(found) if found == expected => Ok(()),
        Ok(_) | Err(CborError::UnexpectedType) => Err(FormatError::Members),
        Err(error) => Err(FormatError::Encoding(error)),
    }
}

fn count(found: u64, expected: u64) -> Result<(), FormatError> {
    if found == expected {
        Ok(())
    } else {
        Err(FormatError::Members)
    }
}

/// Decodes a manifest. The bytes must be the one encoding
/// [`encode_manifest`] produces for the value.
pub fn decode_manifest(bytes: &[u8]) -> Result<Manifest, FormatError> {
    pas_cbor::validate(bytes)?;
    let mut d = Decoder::new(bytes);
    count(d.map()?, 10)?;
    key(&mut d, 0)?;
    let version = d.u64()?;
    if version != FORMAT_VERSION {
        return Err(FormatError::Version(version));
    }
    key(&mut d, 1)?;
    let journal = AgentId(*d.bytes_exact()?);
    key(&mut d, 2)?;
    let genesis_writer = *d.bytes_exact()?;
    key(&mut d, 3)?;
    let genesis_epoch = d.u64()?;
    key(&mut d, 4)?;
    count(d.array()?, 4)?;
    let seq = d.u64()?;
    let prev = Digest(*d.bytes_exact()?);
    let epoch = d.u64()?;
    let writer = *d.bytes_exact()?;
    key(&mut d, 5)?;
    count(d.array()?, 2)?;
    let destination = Destination {
        signing: *d.bytes_exact()?,
        encryption: *d.bytes_exact()?,
    };
    key(&mut d, 6)?;
    let package_id = *d.bytes_exact()?;
    key(&mut d, 7)?;
    let created_at = d.u64()?;
    key(&mut d, 8)?;
    let checkpoint = d.u64()?;
    key(&mut d, 9)?;
    let sections_count = d.array()?;
    let mut sections = Vec::new();
    for _ in 0..sections_count {
        count(d.array()?, 3)?;
        let code = d.u64()?;
        let kind = SectionKind::from_code(code).ok_or(FormatError::UnknownSection(code))?;
        let length = d.u64()?;
        let digest = Digest(*d.bytes_exact()?);
        sections.push(SectionEntry {
            kind,
            length,
            digest,
        });
    }
    d.end()?;
    Ok(Manifest {
        journal,
        genesis_writer,
        genesis_epoch,
        head: Position {
            journal,
            seq,
            prev,
            epoch,
            writer,
            authority: None,
        },
        destination,
        package_id,
        created_at,
        checkpoint,
        sections,
    })
}

/// Encodes the inner file: the version, the signed manifest and the
/// sections.
pub fn encode_inner(signed_manifest: &[u8], sections: &[&[u8]]) -> Vec<u8> {
    let mut out = Out::new();
    out.array(3);
    out.uint(FORMAT_VERSION);
    out.bytes(signed_manifest);
    out.array(sections.len());
    for section in sections {
        out.bytes(section);
    }
    out.into_bytes()
}

/// The parts of an inner file, borrowed from it.
pub struct Inner<'a> {
    /// The signed manifest.
    pub signed_manifest: &'a [u8],
    /// The sections, in order.
    pub sections: Vec<&'a [u8]>,
}

/// Splits an inner file into its parts.
pub fn decode_inner(bytes: &[u8]) -> Result<Inner<'_>, FormatError> {
    pas_cbor::validate(bytes)?;
    let mut d = Decoder::new(bytes);
    count(d.array()?, 3)?;
    let version = d.u64()?;
    if version != FORMAT_VERSION {
        return Err(FormatError::Version(version));
    }
    let signed_manifest = d.bytes()?;
    let n = d.array()?;
    let mut sections = Vec::new();
    for _ in 0..n {
        sections.push(d.bytes()?);
    }
    d.end()?;
    Ok(Inner {
        signed_manifest,
        sections,
    })
}

/// Encodes the header that HPKE authenticates as associated data: the
/// version, the recipient's key and the encapsulated key.
pub fn encode_header(recipient: &[u8; X25519_LEN], encapped: &[u8]) -> Vec<u8> {
    let mut out = Out::new();
    out.array(3);
    out.uint(FORMAT_VERSION);
    out.bytes(recipient);
    out.bytes(encapped);
    out.into_bytes()
}

/// Encodes the outer envelope.
pub fn encode_outer(recipient: &[u8; X25519_LEN], encapped: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let mut out = Out::new();
    out.array(4);
    out.uint(FORMAT_VERSION);
    out.bytes(recipient);
    out.bytes(encapped);
    out.bytes(ciphertext);
    out.into_bytes()
}

/// The parts of an outer envelope, borrowed from it.
pub struct Outer<'a> {
    /// The recipient's X25519 public key.
    pub recipient: [u8; X25519_LEN],
    /// The HPKE encapsulated key.
    pub encapped: &'a [u8],
    /// The encrypted inner file.
    pub ciphertext: &'a [u8],
}

/// Splits an outer envelope into its parts.
pub fn decode_outer(bytes: &[u8]) -> Result<Outer<'_>, FormatError> {
    pas_cbor::validate(bytes)?;
    let mut d = Decoder::new(bytes);
    count(d.array()?, 4)?;
    let version = d.u64()?;
    if version != FORMAT_VERSION {
        return Err(FormatError::Version(version));
    }
    let recipient = *d.bytes_exact()?;
    let encapped = d.bytes()?;
    let ciphertext = d.bytes()?;
    d.end()?;
    Ok(Outer {
        recipient,
        encapped,
        ciphertext,
    })
}

/// Encodes a list of byte strings: the journal section.
pub fn encode_byte_list(items: &[&[u8]]) -> Vec<u8> {
    let mut out = Out::new();
    out.array(items.len());
    for item in items {
        out.bytes(item);
    }
    out.into_bytes()
}

/// Decodes a list of byte strings.
pub fn decode_byte_list(bytes: &[u8]) -> Result<Vec<&[u8]>, FormatError> {
    pas_cbor::validate(bytes)?;
    let mut d = Decoder::new(bytes);
    let n = d.array()?;
    let mut items = Vec::new();
    for _ in 0..n {
        items.push(d.bytes()?);
    }
    d.end()?;
    Ok(items)
}

/// Encodes the artefacts section: `[digest, content]` pairs in ascending
/// order of digest.
pub fn encode_artefacts(artefacts: &[(Digest, &[u8])]) -> Vec<u8> {
    let mut out = Out::new();
    out.array(artefacts.len());
    for (digest, content) in artefacts {
        out.array(2);
        out.bytes(&digest.0);
        out.bytes(content);
    }
    out.into_bytes()
}

/// Decodes the artefacts section. Ordering and digests are checked by the
/// verifier.
pub fn decode_artefacts(bytes: &[u8]) -> Result<Vec<(Digest, &[u8])>, FormatError> {
    pas_cbor::validate(bytes)?;
    let mut d = Decoder::new(bytes);
    let n = d.array()?;
    let mut items = Vec::new();
    for _ in 0..n {
        count(d.array()?, 2)?;
        let digest = Digest(*d.bytes_exact()?);
        items.push((digest, d.bytes()?));
    }
    d.end()?;
    Ok(items)
}

/// Encodes the extensions section: `[name, content]` pairs in ascending
/// order of name.
pub fn encode_extensions(extensions: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Out::new();
    out.array(extensions.len());
    for (name, content) in extensions {
        out.array(2);
        out.text(name);
        out.bytes(content);
    }
    out.into_bytes()
}

/// Decodes the extensions section.
pub fn decode_extensions(bytes: &[u8]) -> Result<Vec<(String, &[u8])>, FormatError> {
    pas_cbor::validate(bytes)?;
    let mut d = Decoder::new(bytes);
    let n = d.array()?;
    let mut items = Vec::new();
    for _ in 0..n {
        count(d.array()?, 2)?;
        if d.peek()? != Kind::Text {
            return Err(FormatError::Members);
        }
        let name = String::from(d.str()?);
        items.push((name, d.bytes()?));
    }
    d.end()?;
    Ok(items)
}
