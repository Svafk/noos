//! A signed journal and a state of the procurement example, and the keys
//! and randomness the package tests use.

#![allow(dead_code)]

use core::convert::Infallible;

use ed25519_dalek::SigningKey;
use enterprise_procurement::{Entry, Point, journal, state};
use hpke::kem::X25519HkdfSha256;
use hpke::rand_core::{TryCryptoRng, TryRng};
use hpke::{Kem, Serializable};
use pas_journal::chain::{MAX_ENTRY_LEN, Position};
use pas_journal::entry::Body;
use pas_journal::envelope::Signer;
use pas_journal::journal::Journal;
use pas_journal::store::{Index, Store};
use pas_model::codec::encode;
use pas_model::memory::ArtefactRef;
use pas_model::{AgentId, Digest, State, Timestamp};
use pas_package::Destination;
use sha2::{Digest as _, Sha256};

pub const AGENT: AgentId = AgentId([0x42; 32]);

/// The PDF the example's requisition comes with, as far as the tests care.
pub const PDF: &[u8] = b"%PDF-1.7 requisition PR-1042 (test content)";

pub fn source() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

pub fn destination_signer() -> SigningKey {
    SigningKey::from_bytes(&[8u8; 32])
}

/// An X25519 key pair derived from `seed`: (secret, public).
pub fn x25519(seed: u8) -> ([u8; 32], [u8; 32]) {
    let (secret, public) = X25519HkdfSha256::derive_keypair(&[seed; 32]);
    let mut s = [0u8; 32];
    let mut p = [0u8; 32];
    s.copy_from_slice(&secret.to_bytes());
    p.copy_from_slice(&public.to_bytes());
    (s, p)
}

pub fn destination() -> (Destination, [u8; 32]) {
    let (secret, public) = x25519(9);
    (
        Destination {
            signing: Signer::public_key(&destination_signer()),
            encryption: public,
        },
        secret,
    )
}

pub fn genesis() -> Position {
    Position::genesis(AGENT, Signer::public_key(&source()), 1)
}

pub fn sha256(bytes: &[u8]) -> Digest {
    Digest(Sha256::digest(bytes).into())
}

/// A deterministic generator for tests: SHA-256 over a counter. Not for
/// any other use.
pub struct TestRng(pub u64);

impl TryRng for TestRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut bytes = [0u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut bytes = [0u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        for chunk in dst.chunks_mut(32) {
            self.0 += 1;
            let block: [u8; 32] = Sha256::digest(self.0.to_le_bytes()).into();
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for TestRng {}

#[derive(Default)]
struct VecStore(Vec<Vec<u8>>);

impl Store for VecStore {
    type Error = ();

    fn len(&self) -> Result<u64, ()> {
        Ok(self.0.len() as u64)
    }

    fn read<'b>(&self, seq: u64, buffer: &'b mut [u8]) -> Result<Option<&'b [u8]>, ()> {
        let Some(entry) = self.0.get(seq as usize) else {
            return Ok(None);
        };
        let target = buffer.get_mut(..entry.len()).ok_or(())?;
        target.copy_from_slice(entry);
        Ok(Some(target))
    }

    fn append(&mut self, seq: u64, bytes: &[u8], _: &Index) -> Result<(), ()> {
        if seq != self.0.len() as u64 {
            return Err(());
        }
        self.0.push(bytes.to_vec());
        Ok(())
    }
}

/// The state of the example at `point`, naming [`PDF`] as its one artefact.
pub fn example_state(point: Point) -> State {
    let mut state = state(point);
    state.world.artefacts = vec![ArtefactRef {
        digest: sha256(PDF),
        media_type: "application/pdf".into(),
        size: PDF.len() as u64,
        name: Some("PR-1042.pdf".into()),
    }];
    state.check().expect("a valid example state");
    state
}

/// A built journal: the signed entries, the state bytes and the checkpoint.
pub struct Built {
    pub entries: Vec<Vec<u8>>,
    pub state: Vec<u8>,
    pub checkpoint: u64,
}

impl Built {
    pub fn journal(&self) -> Vec<&[u8]> {
        self.entries.iter().map(Vec::as_slice).collect()
    }
}

/// Signs the example journal up to `point`, adds a checkpoint that names
/// `state_bytes` and, if `handover`, a lease transfer to the destination.
pub fn build(point: Point, state_bytes: Vec<u8>, handover: bool) -> Built {
    build_from(journal_entries(point), state_bytes, handover)
}

/// As [`build`], from the given entries of the example's journal.
pub fn build_from(entries: Vec<Entry>, state_bytes: Vec<u8>, handover: bool) -> Built {
    let signer = source();
    let mut journal = Journal::create(VecStore::default(), genesis()).expect("empty");
    let mut scratch = vec![0u8; MAX_ENTRY_LEN];
    let mut out = vec![0u8; MAX_ENTRY_LEN];
    let mut digests: Vec<Digest> = Vec::new();
    let at = Timestamp(1_800_000_000_000);
    for entry in entries {
        let owned;
        let body = match &entry {
            Entry::Message(message) => {
                owned = encode(message);
                Body::Message(&owned)
            }
            Entry::Intent { key, class, call } => {
                owned = encode(call);
                Body::ActionIntent {
                    key: *key,
                    class: *class,
                    call: &owned,
                }
            }
            Entry::Result {
                key,
                intent,
                result,
            } => {
                owned = encode(result);
                Body::ActionResult {
                    key: *key,
                    intent: intent.0,
                    intent_digest: digests[intent.0 as usize],
                    result: &owned,
                }
            }
            Entry::Fact(fact) => {
                owned = encode(fact);
                Body::MemoryFact(&owned)
            }
            Entry::Grant(grant) => {
                owned = encode(grant);
                Body::Grant(&owned)
            }
            Entry::Other => Body::SchemaDeclaration {
                model: pas_model::SCHEMA_VERSION.into(),
            },
        };
        let appended = journal
            .append(&signer, at, body, &mut scratch, &mut out)
            .expect("append");
        digests.push(appended.digest);
    }
    let checkpoint = journal.position().seq;
    journal
        .append(
            &signer,
            at,
            Body::Checkpoint {
                state: sha256(&state_bytes),
            },
            &mut scratch,
            &mut out,
        )
        .expect("checkpoint");
    if handover {
        let epoch = journal.position().epoch + 1;
        journal
            .append(
                &signer,
                at,
                Body::LeaseTransfer {
                    to: Signer::public_key(&destination_signer()),
                    epoch,
                },
                &mut scratch,
                &mut out,
            )
            .expect("lease transfer");
    }
    Built {
        entries: journal.into_store().0,
        state: state_bytes,
        checkpoint,
    }
}

/// The entries of the example's journal up to `point`.
pub fn journal_entries(point: Point) -> Vec<Entry> {
    let mut entries = journal(point);
    entries.truncate(point.as_of() as usize + 1);
    entries
}
