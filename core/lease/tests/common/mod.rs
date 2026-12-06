//! What the tests of the lease share: fixed keys, a journal in memory, an
//! authority with one agent, and the steps of holding and handing over.

#![allow(dead_code)]

use ed25519_dalek::SigningKey;
use pas_journal::chain::{MAX_ENTRY_LEN, Position};
use pas_journal::entry::Body;
use pas_journal::envelope::Signer;
use pas_journal::journal::Journal;
use pas_journal::store::{Index, Store};
use pas_lease::authority::{Authority, MAX_CERTIFICATE_LEN, Outcome, Refusal};
use pas_lease::request::{Disposition, Entries, Grants, Instance, Operation, Request};
use pas_model::{AgentId, Timestamp};

pub const AGENT: AgentId = AgentId([0xa9; 32]);
pub const CONTENT: &[u8] = &[0xa1, 0x00, 0x65, b'h', b'e', b'l', b'l', b'o'];
/// The term of a lease, in ms.
pub const TERM: u64 = 30_000;
/// The time a handover stays open, in ms.
pub const HANDOVER: u64 = 60_000;

pub fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

pub fn authority_key() -> SigningKey {
    key(0x09)
}
pub fn source_key() -> SigningKey {
    key(0x07)
}
pub fn destination_key() -> SigningKey {
    key(0x08)
}
pub fn principal_key() -> SigningKey {
    key(0x0c)
}

pub const SOURCE: Instance = [0x51; 16];
pub const DESTINATION: Instance = [0xd1; 16];

pub fn genesis() -> Position {
    Position::genesis(AGENT, Signer::public_key(&source_key()), 1)
        .with_authority(Signer::public_key(&authority_key()))
}

#[derive(Default, Clone)]
pub struct VecStore(pub Vec<Vec<u8>>);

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

pub type Lease = Authority<SigningKey, 4>;

pub fn authority() -> Lease {
    let mut authority = Authority::new(authority_key(), TERM, HANDOVER);
    authority
        .register(
            genesis(),
            Signer::public_key(&principal_key()),
            Timestamp(HANDOVER),
        )
        .unwrap();
    authority
}

/// Appends `body` signed by `signer` and returns the signed bytes.
pub fn append(journal: &mut Journal<VecStore>, signer: &SigningKey, body: Body<'_>) -> Vec<u8> {
    let mut scratch = [0u8; 1024];
    let mut out = [0u8; 1024];
    let appended = journal
        .append(signer, Timestamp(0), body, &mut scratch, &mut out)
        .unwrap();
    out[..appended.len].to_vec()
}

pub fn request(signer: &SigningKey, epoch: u64, at: u64, operation: Operation<'_>) -> Vec<u8> {
    let request = Request {
        journal: AGENT,
        epoch,
        at: Timestamp(at),
        operation,
    };
    let mut scratch = vec![0u8; 2 * MAX_ENTRY_LEN];
    let mut out = vec![0u8; 2 * MAX_ENTRY_LEN];
    let length = request.seal(signer, &mut scratch, &mut out).unwrap();
    out[..length].to_vec()
}

pub fn submit(authority: &mut Lease, bytes: &[u8], now: u64) -> Result<Outcome, Refusal> {
    let mut out = [0u8; MAX_CERTIFICATE_LEN];
    authority.submit(bytes, Timestamp(now), &mut out)
}

/// Like [`submit`], and returns the certificate it issued.
pub fn certified(authority: &mut Lease, bytes: &[u8], now: u64) -> (Outcome, Vec<u8>) {
    let mut out = [0u8; MAX_CERTIFICATE_LEN];
    let outcome = authority.submit(bytes, Timestamp(now), &mut out).unwrap();
    let length = match outcome {
        Outcome::Aborted { certificate, .. } | Outcome::TakenOver { certificate, .. } => {
            certificate
        }
        other => panic!("no certificate: {other:?}"),
    };
    (outcome, out[..length].to_vec())
}

pub fn activate(
    authority: &mut Lease,
    signer: &SigningKey,
    epoch: u64,
    instance: Instance,
    now: u64,
) {
    let bytes = request(signer, epoch, now, Operation::Activate { instance });
    assert!(matches!(
        submit(authority, &bytes, now),
        Ok(Outcome::Activated { .. })
    ));
}

pub fn renew(
    authority: &mut Lease,
    signer: &SigningKey,
    epoch: u64,
    instance: Instance,
    entries: &[&[u8]],
    now: u64,
) -> Result<Outcome, Refusal> {
    let entries = Entries::List(entries);
    let bytes = request(signer, epoch, now, Operation::Renew { instance, entries });
    submit(authority, &bytes, now)
}

/// A source that holds the lease in epoch 1 and has appended two entries,
/// reported to the authority at 2 s.
pub fn running() -> (Lease, Journal<VecStore>) {
    let mut authority = authority();
    activate(&mut authority, &source_key(), 1, SOURCE, 1_000);
    let mut journal = Journal::create(VecStore::default(), genesis()).unwrap();
    let first = append(&mut journal, &source_key(), Body::Message(CONTENT));
    let last = append(&mut journal, &source_key(), Body::Message(CONTENT));
    renew(
        &mut authority,
        &source_key(),
        1,
        SOURCE,
        &[&first, &last],
        2_000,
    )
    .unwrap();
    (authority, journal)
}

pub const GRANTS: &[(u32, Disposition)] = &[(1, Disposition::Carried), (2, Disposition::Ended)];

/// The source fences itself with a lease transfer to the destination in
/// epoch 2, and begins the handover. Returns the request it sent.
pub fn hand_over(authority: &mut Lease, journal: &mut Journal<VecStore>) -> Vec<u8> {
    let transfer = append(
        journal,
        &source_key(),
        Body::LeaseTransfer {
            to: Signer::public_key(&destination_key()),
            epoch: 2,
        },
    );
    let bytes = request(
        &source_key(),
        1,
        3_000,
        Operation::BeginHandover {
            instance: SOURCE,
            entries: Entries::List(&[&transfer]),
            grants: Grants::List(GRANTS),
        },
    );
    assert!(matches!(
        submit(authority, &bytes, 3_000),
        Ok(Outcome::HandoverBegun { .. })
    ));
    bytes
}
