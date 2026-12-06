//! Fencing at a gateway: the catalogue cases in which a party outside the
//! runtime must refuse a copy that does not hold the lease
//! (`conformance/catalog.md`). Each case has an accepted twin.

mod common;

use common::*;
use ed25519_dalek::SigningKey;
use pas_journal::envelope::Signer;
use pas_journal::journal::Journal;
use pas_lease::authority::{Outcome, Refusal};
use pas_lease::gateway::{CredentialRequest, Denial, Gateway, GatewayId};
use pas_lease::holder::Holder;
use pas_lease::request::{Instance, Operation};
use pas_model::{IdempotencyKey, Timestamp};

type Fence = Gateway<4, 64>;

/// The gateway the requests are for.
const GATEWAY: GatewayId = [0x6a; 16];

/// The effect both copies want to make: submitting the requisition.
const SUBMIT: IdempotencyKey = IdempotencyKey([0x5b; 16]);

fn credential(
    signer: &SigningKey,
    epoch: u64,
    instance: Instance,
    key: IdempotencyKey,
    nonce: u8,
) -> Vec<u8> {
    let request = CredentialRequest {
        journal: AGENT,
        epoch,
        instance,
        key,
        nonce: [nonce; 16],
        gateway: GATEWAY,
    };
    let mut out = [0u8; 256];
    let length = request.seal(signer, &mut out).unwrap();
    out[..length].to_vec()
}

/// Asks the gateway, which reads the authority's record at `now`.
fn admit(gateway: &mut Fence, authority: &Lease, bytes: &[u8], now: u64) -> Result<(), Denial> {
    gateway
        .admit(bytes, authority.inspect(&AGENT), Timestamp(now))
        .map(|_| ())
}

/// The lease has moved from the source, in epoch 1, to the destination, in
/// epoch 2, which holds it from 4 s.
fn moved() -> (Lease, Journal<VecStore>) {
    let (mut authority, mut journal) = running();
    hand_over(&mut authority, &mut journal);
    activate(&mut authority, &destination_key(), 2, DESTINATION, 4_000);
    (authority, journal)
}

/// N-RPL-04: the lease is at epoch 2; a request carrying epoch 1 is refused
/// as stale, and a request of epoch 2 presented a second time is refused
/// as a replay.
#[test]
fn n_rpl_04_a_stale_or_replayed_request_is_refused() {
    let (authority, _) = moved();
    let mut gateway = Fence::new(GATEWAY);

    let stale = credential(&source_key(), 1, SOURCE, SUBMIT, 1);
    assert_eq!(
        admit(&mut gateway, &authority, &stale, 5_000),
        Err(Denial::Stale { current: 2 })
    );

    let current = credential(&destination_key(), 2, DESTINATION, SUBMIT, 2);
    admit(&mut gateway, &authority, &current, 5_000).unwrap();
    assert_eq!(
        admit(&mut gateway, &authority, &current, 5_001),
        Err(Denial::Replayed)
    );
    assert_eq!(gateway.highest(&AGENT), Some(2));
}

/// N-RPL-04, across gateways: a request admitted by one gateway is refused
/// by another, whose nonces it has not seen.
#[test]
fn n_rpl_04_a_request_for_one_gateway_is_refused_by_another() {
    let (authority, _) = moved();
    let mut first = Fence::new(GATEWAY);
    let mut second = Fence::new([0x6b; 16]);
    let bytes = credential(&destination_key(), 2, DESTINATION, SUBMIT, 1);
    admit(&mut first, &authority, &bytes, 5_000).unwrap();
    assert_eq!(
        admit(&mut second, &authority, &bytes, 5_000),
        Err(Denial::OtherGateway)
    );
}

/// N-RPL-04, twin: a fresh request of the current epoch is admitted.
#[test]
fn n_rpl_04_twin_a_fresh_request_of_the_current_epoch_is_admitted() {
    let (authority, _) = moved();
    let mut gateway = Fence::new(GATEWAY);
    for nonce in 1..=3 {
        let fresh = credential(&destination_key(), 2, DESTINATION, SUBMIT, nonce);
        admit(&mut gateway, &authority, &fresh, 5_000).unwrap();
    }
}

/// N-DUP-06: the lease moved; source and destination both hold the same
/// open intent and both ask for the credential to submit. The gateway
/// refuses the source, so the ERP receives one submission.
#[test]
fn n_dup_06_of_two_copies_with_the_same_intent_only_the_holder_is_served() {
    let (authority, _) = moved();
    let mut gateway = Fence::new(GATEWAY);
    let mut erp = Vec::new();

    for (signer, epoch, instance, nonce) in [
        (source_key(), 1, SOURCE, 1),
        (destination_key(), 2, DESTINATION, 2),
        (source_key(), 1, SOURCE, 3),
    ] {
        let bytes = credential(&signer, epoch, instance, SUBMIT, nonce);
        if admit(&mut gateway, &authority, &bytes, 5_000).is_ok() {
            erp.push(instance);
        }
    }
    assert_eq!(erp, [DESTINATION]);
}

/// N-CRED-04: the destination holds the full state and the journal but has
/// not taken the lease. Its request is refused; after it activates, the
/// same kind of request is admitted (the twin).
#[test]
fn n_cred_04_holding_the_state_confers_no_authority() {
    let (mut authority, mut journal) = running();
    hand_over(&mut authority, &mut journal);
    let mut gateway = Fence::new(GATEWAY);

    let before = credential(&destination_key(), 2, DESTINATION, SUBMIT, 1);
    assert_eq!(
        admit(&mut gateway, &authority, &before, 4_000),
        Err(Denial::NotHolder)
    );

    activate(&mut authority, &destination_key(), 2, DESTINATION, 4_000);
    let after = credential(&destination_key(), 2, DESTINATION, SUBMIT, 2);
    admit(&mut gateway, &authority, &after, 4_001).unwrap();
}

/// N-CRED-06: the storage of a running source, key included, is copied and
/// opened by a second process. The copy has no activation, so its request
/// is refused while the original's is admitted. No storage lock is
/// involved.
#[test]
fn n_cred_06_a_copied_store_has_no_lease() {
    let (authority, journal) = running();
    let mut gateway = Fence::new(GATEWAY);

    // The copy holds the same journal and the same signing key.
    let copy = journal.store().clone();
    assert_eq!(copy.0, journal.store().0);
    let copied_instance = [0xc0; 16];

    let from_copy = credential(&source_key(), 1, copied_instance, SUBMIT, 1);
    assert_eq!(
        admit(&mut gateway, &authority, &from_copy, 3_000),
        Err(Denial::NotHolder)
    );
    let from_original = credential(&source_key(), 1, SOURCE, SUBMIT, 2);
    admit(&mut gateway, &authority, &from_original, 3_000).unwrap();
}

/// A request of the right epoch and instance must also be signed by the
/// writer of the epoch.
#[test]
fn a_request_not_signed_by_the_writer_is_refused() {
    let (authority, _) = running();
    let mut gateway = Fence::new(GATEWAY);
    let forged = credential(&destination_key(), 1, SOURCE, SUBMIT, 1);
    assert!(matches!(
        admit(&mut gateway, &authority, &forged, 3_000),
        Err(Denial::Signature(_))
    ));
}

/// N-FLT-04: the source loses its connection to the authority. It stops
/// risky effects at `T − M` by its own clock; the gateway refuses it once
/// its lease has expired; the takeover follows the written rule and
/// advances the epoch.
#[test]
fn n_flt_04_a_partitioned_source_fails_closed_and_is_taken_over() {
    const MARGIN: u64 = 5_000;
    // The source was activated at 1 s and last renewed at 2 s; then the
    // partition began.
    let (mut authority, _) = running();
    let mut holder = Holder::activated(AGENT, 1, SOURCE, TERM, MARGIN, Timestamp(1_000));
    holder.renewed(Timestamp(2_000));
    let expires = 2_000 + TERM;
    let mut gateway = Fence::new(GATEWAY);

    // Twin: before T − M the source may act, and the gateway admits it.
    assert!(holder.may_act(Timestamp(expires - MARGIN - 1)));
    let early = credential(&source_key(), 1, SOURCE, SUBMIT, 1);
    admit(&mut gateway, &authority, &early, expires - MARGIN - 1).unwrap();

    // From T − M the source stops by itself.
    assert!(!holder.may_act(Timestamp(expires - MARGIN)));
    // A source that did not stop is refused once its lease has expired.
    let late = credential(&source_key(), 1, SOURCE, SUBMIT, 2);
    assert_eq!(
        admit(&mut gateway, &authority, &late, expires),
        Err(Denial::NotHolder)
    );

    // The principal takes over: not before expiry, then into epoch 2.
    let new_writer = destination_key();
    let takeover = |at: u64| {
        request(
            &principal_key(),
            1,
            at,
            Operation::TakeOver {
                writer: Signer::public_key(&new_writer),
                deadline: Timestamp(at + HANDOVER),
            },
        )
    };
    assert_eq!(
        submit(&mut authority, &takeover(expires - 1), expires - 1),
        Err(Refusal::NotExpired)
    );
    let (outcome, _) = certified(&mut authority, &takeover(expires), expires);
    assert!(matches!(outcome, Outcome::TakenOver { epoch: 2, .. }));
    assert_eq!(authority.inspect(&AGENT).unwrap().epoch, 2);
}

/// N-FLT-05: after the takeover the partition heals and the source retries
/// its pending calls. Every one is refused as stale, at the gateway and at
/// the authority, which tells the source the current epoch: it has been
/// superseded and stops. The new holder is served (the twin).
#[test]
fn n_flt_05_after_a_takeover_the_former_holder_is_refused_as_stale() {
    let (mut authority, journal) = running();
    let expires = 2_000 + TERM;
    let new_writer = destination_key();
    let takeover = request(
        &principal_key(),
        1,
        expires,
        Operation::TakeOver {
            writer: Signer::public_key(&new_writer),
            deadline: Timestamp(expires + HANDOVER),
        },
    );
    certified(&mut authority, &takeover, expires);
    activate(&mut authority, &new_writer, 2, DESTINATION, expires + 1);
    let mut gateway = Fence::new(GATEWAY);

    let served = credential(&new_writer, 2, DESTINATION, SUBMIT, 1);
    admit(&mut gateway, &authority, &served, expires + 2).unwrap();

    for nonce in 2..5 {
        let retry = credential(&source_key(), 1, SOURCE, SUBMIT, nonce);
        assert_eq!(
            admit(&mut gateway, &authority, &retry, expires + 3),
            Err(Denial::Stale { current: 2 })
        );
    }
    let last = journal.store().0[1].clone();
    assert_eq!(
        renew(
            &mut authority,
            &source_key(),
            1,
            SOURCE,
            &[&last],
            expires + 3
        ),
        Err(Refusal::StaleEpoch { current: 2 })
    );
}

/// A gateway that cannot remember another request refuses rather than
/// risk admitting a replay.
#[test]
fn a_full_gateway_refuses() {
    let (authority, _) = running();
    let mut gateway = Gateway::<4, 2>::new(GATEWAY);
    for nonce in 1..=2 {
        let bytes = credential(&source_key(), 1, SOURCE, SUBMIT, nonce);
        gateway
            .admit(&bytes, authority.inspect(&AGENT), Timestamp(3_000))
            .unwrap();
    }
    let bytes = credential(&source_key(), 1, SOURCE, SUBMIT, 3);
    assert_eq!(
        gateway.admit(&bytes, authority.inspect(&AGENT), Timestamp(3_000)),
        Err(Denial::Full)
    );
}
