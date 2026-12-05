//! Fixtures for the negative conformance cases of `conformance/catalog.md`
//! that bind to the journal.
//!
//! The cases themselves are in `tests/cases.rs`. They use only the public
//! interface of `pas-journal`. Where a case needs bytes that the reference
//! implementation refuses to produce (a payload that is not deterministic,
//! an entry without a required field, an object signed under another
//! context label), this crate builds the signed object itself from
//! `specification/journal.md`, section 3, rather than from the reference
//! implementation's constants. A case therefore also checks that the
//! implementation follows the specification, not only itself.

use ed25519_dalek::SigningKey;
use pas_journal::cbor;
use pas_journal::chain::{MAX_ENTRY_LEN, Position};
use pas_journal::entry::{Body, Entry, Header};
use pas_journal::envelope::{KEY_LEN, Signer};
use pas_journal::journal::{self, Appended, Journal};
use pas_journal::store::{Index, Store};
use pas_model::{AgentId, EffectClass, IdempotencyKey, Timestamp};

/// The agent whose journal most cases use.
pub const AGENT_A: AgentId = AgentId([0xa1; 32]);
/// A second agent, for cases that mix two journals.
pub const AGENT_B: AgentId = AgentId([0xb2; 32]);
/// The clock value written into every entry. It orders nothing.
pub const AT: Timestamp = Timestamp(1_800_000_000_000);
/// Content of the state model: the map `{0: "hello"}`, deterministically
/// encoded.
pub const CONTENT: &[u8] = &[0xa1, 0x00, 0x65, b'h', b'e', b'l', b'l', b'o'];
/// The first epoch of every journal here.
pub const EPOCH: u64 = 1;
/// The context label of a journal entry (`journal.md`, section 3.2).
pub const ENTRY_CONTEXT: &[u8] = b"pas.journal.entry.v0";

/// The key of the first writer.
pub fn writer() -> SigningKey {
    SigningKey::from_bytes(&[0x07; 32])
}

/// A key that is not the writer's.
pub fn stranger() -> SigningKey {
    SigningKey::from_bytes(&[0x09; 32])
}

/// The public key of `key`.
pub fn public(key: &SigningKey) -> [u8; KEY_LEN] {
    Signer::public_key(key)
}

/// The genesis position of `agent`'s journal, first written by `key`.
pub fn genesis(agent: AgentId, key: &SigningKey) -> Position {
    Position::genesis(agent, public(key), EPOCH)
}

/// An action intent with key `key` and content [`CONTENT`].
pub fn intent(key: IdempotencyKey) -> Body<'static> {
    Body::ActionIntent {
        key,
        class: EffectClass::AtMostOnce,
        call: CONTENT,
    }
}

/// A result that names the intent `answered` under the key `key`.
pub fn result(key: IdempotencyKey, answered: &Appended) -> Body<'static> {
    Body::ActionResult {
        key,
        intent: answered.seq,
        intent_digest: answered.digest,
        result: CONTENT,
    }
}

/// The error of [`VecStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreError {
    /// An append out of sequence.
    NotNext,
    /// A read into a buffer shorter than the entry.
    Short,
}

impl core::fmt::Display for StoreError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::NotNext => "entry is not the next in sequence",
            Self::Short => "buffer is shorter than the entry",
        })
    }
}

/// A store whose entries a case may change, remove or reorder, as an
/// attacker with access to the storage could.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VecStore {
    /// The signed bytes of each entry, in order of storage.
    pub entries: Vec<Vec<u8>>,
}

impl Store for VecStore {
    type Error = StoreError;

    fn len(&self) -> Result<u64, StoreError> {
        Ok(self.entries.len() as u64)
    }

    fn read<'b>(&self, seq: u64, buffer: &'b mut [u8]) -> Result<Option<&'b [u8]>, StoreError> {
        let Some(entry) = usize::try_from(seq)
            .ok()
            .and_then(|seq| self.entries.get(seq))
        else {
            return Ok(None);
        };
        // A short buffer is an error, never a partial entry (`Store::read`).
        let target = buffer.get_mut(..entry.len()).ok_or(StoreError::Short)?;
        target.copy_from_slice(entry);
        Ok(Some(target))
    }

    fn append(&mut self, seq: u64, bytes: &[u8], _: &Index) -> Result<(), StoreError> {
        if seq != self.entries.len() as u64 {
            return Err(StoreError::NotNext);
        }
        self.entries.push(bytes.to_vec());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Store, StoreError, VecStore};

    #[test]
    fn a_short_buffer_is_an_error() {
        let store = VecStore {
            entries: vec![vec![1, 2, 3]],
        };
        assert_eq!(store.read(0, &mut [0; 2]), Err(StoreError::Short));
        assert_eq!(store.read(0, &mut [0; 3]), Ok(Some(&[1, 2, 3][..])));
        assert_eq!(store.read(1, &mut [0; 3]), Ok(None));
    }
}

/// A journal written through the reference implementation's writer, with
/// all of its checks.
#[derive(Debug)]
pub struct Log {
    /// The journal.
    pub journal: Journal<VecStore>,
    /// Its genesis position.
    pub genesis: Position,
}

impl Log {
    /// An empty journal of `agent`, first written by [`writer`].
    pub fn new(agent: AgentId) -> Self {
        let genesis = genesis(agent, &writer());
        let journal = Journal::create(VecStore::default(), genesis).expect("empty store");
        Self { journal, genesis }
    }

    /// Appends `body`, signed by `key`, through the writer's checks.
    pub fn try_push(
        &mut self,
        key: &SigningKey,
        body: Body<'_>,
    ) -> Result<Appended, journal::Error<StoreError>> {
        let mut scratch = vec![0u8; MAX_ENTRY_LEN];
        let mut out = vec![0u8; MAX_ENTRY_LEN];
        self.journal.append(key, AT, body, &mut scratch, &mut out)
    }

    /// Appends `body` signed by [`writer`]; the case's setup, so it must
    /// succeed.
    pub fn push(&mut self, body: Body<'_>) -> Appended {
        self.try_push(&writer(), body)
            .expect("setup entry is valid")
    }

    /// A copy of the stored entries.
    pub fn store(&self) -> VecStore {
        self.journal.store().clone()
    }

    /// The position after the last entry.
    pub fn position(&self) -> Position {
        *self.journal.position()
    }
}

/// Verifies the whole of `store` from `genesis`, against `known` if given.
pub fn verify(
    store: &VecStore,
    genesis: Position,
    known: Option<&Position>,
) -> Result<Position, journal::Error<StoreError>> {
    let mut buffer = vec![0u8; MAX_ENTRY_LEN];
    journal::verify(store, genesis, known, &mut buffer)
}

/// The position after `entries` by the chain rules alone, without the
/// pairing of intents and results. Panics if an entry does not chain.
pub fn chained(genesis: Position, entries: &[Vec<u8>]) -> Position {
    let mut position = genesis;
    for bytes in entries {
        position.accept(bytes).expect("entry chains");
    }
    position
}

/// Signs `body` as the entry that continues `store` and stores it, without
/// any of the writer's checks: what a faulty or hostile writer holding the
/// key would do.
pub fn forge(store: &mut VecStore, genesis: Position, key: &SigningKey, body: Body<'_>) {
    let position = chained(genesis, &store.entries);
    let entry = Entry {
        header: Header {
            journal: position.journal,
            seq: position.seq,
            prev: position.prev,
            epoch: position.epoch,
            at: AT,
        },
        body,
    };
    let mut scratch = vec![0u8; MAX_ENTRY_LEN];
    let mut out = vec![0u8; MAX_ENTRY_LEN];
    let length = entry
        .seal(key, &mut scratch, &mut out)
        .expect("entry seals");
    store.entries.push(out[..length].to_vec());
}

/// Appends `bytes` as a CBOR byte string: its head, then the bytes.
fn push_bstr(out: &mut Vec<u8>, bytes: &[u8]) {
    let mut head = [0u8; 9];
    let length = cbor::bytes_head(bytes.len(), &mut head);
    out.extend_from_slice(&head[..length]);
    out.extend_from_slice(bytes);
}

/// Builds a signed object from `journal.md`, section 3, signing `payload`
/// exactly as given under `context`.
///
/// Unlike the reference implementation's signer, it does not check that
/// the payload is deterministic, so a case can present bytes that a
/// correct writer never produces with a signature that is valid.
pub fn sign_raw(key: &SigningKey, context: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut protected = vec![0xa2, 0x01, 0x27, 0x04, 0x58, 0x20];
    protected.extend_from_slice(&public(key));

    let mut structure = vec![0x84, 0x6a];
    structure.extend_from_slice(b"Signature1");
    push_bstr(&mut structure, &protected);
    push_bstr(&mut structure, context);
    push_bstr(&mut structure, payload);
    let signature = Signer::sign(key, &[&structure]).expect("key signs");

    let mut object = vec![0x84];
    push_bstr(&mut object, &protected);
    object.push(0xa0);
    push_bstr(&mut object, payload);
    push_bstr(&mut object, &signature);
    object
}

/// The fields of an entry header, written into a payload by
/// [`entry_payload`].
#[derive(Debug, Clone, Copy)]
pub struct RawHeader {
    /// Field 1.
    pub journal: AgentId,
    /// Field 2.
    pub seq: u64,
    /// Field 3.
    pub prev: [u8; 32],
    /// Field 4.
    pub epoch: u64,
    /// Field 6.
    pub kind: u64,
}

impl RawHeader {
    /// The header of the entry that continues a journal at `position`.
    pub fn at(position: &Position, kind: u64) -> Self {
        Self {
            journal: position.journal,
            seq: position.seq,
            prev: position.prev.0,
            epoch: position.epoch,
            kind,
        }
    }
}

/// Encodes an entry payload (`journal.md`, section 4) whose body is the
/// already encoded data item `body`. The result is deterministic if `body`
/// is.
pub fn entry_payload(header: &RawHeader, body: &[u8]) -> Vec<u8> {
    let mut buffer = vec![0u8; MAX_ENTRY_LEN];
    let mut e = cbor::Encoder::new(&mut buffer);
    let written = (|| {
        e.map(8)?;
        e.u64(0)?;
        e.u64(0)?;
        e.u64(1)?;
        e.bytes(&header.journal.0)?;
        e.u64(2)?;
        e.u64(header.seq)?;
        e.u64(3)?;
        e.bytes(&header.prev)?;
        e.u64(4)?;
        e.u64(header.epoch)?;
        e.u64(5)?;
        e.u64(AT.0)?;
        e.u64(6)?;
        e.u64(header.kind)?;
        e.u64(7)?;
        e.raw(body)
    })();
    written.expect("an entry fits the largest entry size");
    let length = e.len();
    buffer.truncate(length);
    buffer
}
