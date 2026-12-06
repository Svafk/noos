//! Forks: a new identity with attenuated authority (N-PRIV-02 in
//! `conformance/catalog.md`), with accepted twins.

mod common;

use common::*;
use ed25519_dalek::SigningKey;
use pas_journal::envelope::Signer;
use pas_lease::authority::{FORK_EPOCH, Outcome, Refusal, State};
use pas_lease::fork::{Shares, Widening};
use pas_lease::request::{Instance, Operation};
use pas_model::agent::PrincipalId;
use pas_model::authority::{Binding, CredentialRef, Grant, GrantId, Quantity, ToolId, Unit};
use pas_model::{AgentId, JournalSeq, Timestamp};

const CHILD: AgentId = AgentId([0xc1; 32]);

fn child_key() -> SigningKey {
    key(0x0e)
}

fn fork(
    lease: &mut Lease,
    instance: Instance,
    agent: AgentId,
    at: u64,
) -> Result<Outcome, Refusal> {
    let bytes = request(
        &source_key(),
        1,
        at,
        Operation::Fork {
            instance,
            agent,
            writer: Signer::public_key(&child_key()),
            principal: Signer::public_key(&principal_key()),
        },
    );
    submit(lease, &bytes, at)
}

/// A grant of the parent: purchasing with two tools, until 1 000 000 ms,
/// up to 100 000 cents.
fn parent_grant() -> Grant {
    Grant {
        id: GrantId(1),
        capability: "purchasing".into(),
        tools: vec![ToolId::new("erp.read"), ToolId::new("erp.submit")],
        grantor: PrincipalId("finance".into()),
        granted_at: JournalSeq(3),
        binding: Binding::Agent,
        credential: CredentialRef {
            issuer: "erp".into(),
            handle: "delegation-1".into(),
        },
        expires_at: Some(Timestamp(1_000_000)),
        limit: Some(Quantity {
            unit: Unit::Currency { code: "EUR".into() },
            amount: 100_000,
        }),
        parent: None,
        revoked_at: None,
    }
}

/// A grant of a fork attenuated from [`parent_grant`]: one tool, a shorter
/// time and `amount` of the limit.
fn narrowed(id: u32, amount: u64) -> Grant {
    Grant {
        id: GrantId(id),
        tools: vec![ToolId::new("erp.read")],
        expires_at: Some(Timestamp(500_000)),
        limit: Some(Quantity {
            unit: Unit::Currency { code: "EUR".into() },
            amount,
        }),
        parent: Some(GrantId(1)),
        ..parent_grant()
    }
}

/// N-PRIV-02, identity: a fork that keeps the parent's identifier, or takes
/// one that exists, is refused; so is a fork by a runtime that does not
/// hold the parent's lease.
#[test]
fn n_priv_02_a_fork_needs_a_new_identity_and_the_parents_lease() {
    let (mut lease, _) = running();
    let before = *lease.inspect(&AGENT).unwrap();

    assert_eq!(
        fork(&mut lease, SOURCE, AGENT, 3_000),
        Err(Refusal::AlreadyRegistered)
    );
    assert_eq!(
        fork(&mut lease, [0x99; 16], CHILD, 3_001),
        Err(Refusal::WrongInstance)
    );
    assert_eq!(*lease.inspect(&AGENT).unwrap(), before);
    assert!(lease.inspect(&CHILD).is_none());

    fork(&mut lease, SOURCE, CHILD, 3_002).unwrap();
    assert_eq!(
        fork(&mut lease, SOURCE, CHILD, 3_003),
        Err(Refusal::AlreadyRegistered)
    );
}

/// A fork or a takeover that names a key no one can sign with is refused:
/// the agent could never be activated, and a transfer to it could not be
/// appended. Nothing changes; the same requests with valid keys succeed.
#[test]
fn a_fork_or_takeover_to_an_invalid_key_is_refused() {
    // y = 0 is a point of small order: it decodes, but is weak.
    const WEAK: [u8; 32] = [0; 32];
    let (mut lease, _) = running();
    let before = *lease.inspect(&AGENT).unwrap();

    for (writer, principal) in [
        (WEAK, Signer::public_key(&principal_key())),
        (Signer::public_key(&child_key()), WEAK),
    ] {
        let bytes = request(
            &source_key(),
            1,
            3_000,
            Operation::Fork {
                instance: SOURCE,
                agent: CHILD,
                writer,
                principal,
            },
        );
        assert_eq!(submit(&mut lease, &bytes, 3_000), Err(Refusal::InvalidKey));
    }
    assert!(lease.inspect(&CHILD).is_none());
    fork(&mut lease, SOURCE, CHILD, 3_001).unwrap();

    let expires = 2_000 + TERM;
    let takeover = |writer: [u8; 32]| {
        request(
            &principal_key(),
            1,
            expires,
            Operation::TakeOver {
                writer,
                deadline: Timestamp(expires + HANDOVER),
            },
        )
    };
    assert_eq!(
        submit(&mut lease, &takeover(WEAK), expires),
        Err(Refusal::InvalidKey)
    );
    assert_eq!(lease.inspect(&AGENT).unwrap().epoch, before.epoch);
    certified(
        &mut lease,
        &takeover(Signer::public_key(&destination_key())),
        expires,
    );
    assert_eq!(lease.inspect(&AGENT).unwrap().epoch, 2);
}

/// N-PRIV-02, twin: a fork with a new identifier is registered with its
/// origin at the parent's head; its own writer activates it in its own
/// epoch, and the parent's lease is unchanged.
#[test]
fn n_priv_02_twin_a_fork_is_a_new_agent_with_its_own_lease() {
    let (mut lease, journal) = running();
    let outcome = fork(&mut lease, SOURCE, CHILD, 3_000).unwrap();
    assert_eq!(
        outcome,
        Outcome::Forked {
            origin: *journal.position()
        }
    );

    let child = *lease.inspect(&CHILD).unwrap();
    assert_eq!(child.origin, Some(*journal.position()));
    assert_eq!(child.epoch, FORK_EPOCH);
    assert_eq!(child.writer, Signer::public_key(&child_key()));
    assert!(matches!(child.state, State::Pending { .. }));

    let activation = pas_lease::request::Request {
        journal: CHILD,
        epoch: FORK_EPOCH,
        at: Timestamp(3_001),
        operation: Operation::Activate {
            instance: [0xc2; 16],
        },
    };
    let mut scratch = [0u8; 256];
    let mut out = [0u8; 256];
    let length = activation
        .seal(&child_key(), &mut scratch, &mut out)
        .unwrap();
    assert!(matches!(
        submit(&mut lease, &out[..length], 3_001),
        Ok(Outcome::Activated { .. })
    ));

    let parent = lease.inspect(&AGENT).unwrap();
    assert_eq!(parent.epoch, 1);
    assert!(parent.is_held_by(&SOURCE, Timestamp(3_001)));
}

/// N-PRIV-02, authority: a fork's grant that is not narrowed or divided
/// from its parent's is refused, and nothing is recorded.
#[test]
fn n_priv_02_a_fork_cannot_widen_its_authority() {
    let parents = [parent_grant()];
    let mut shares = Shares::new();

    let mut more_tools = narrowed(10, 10);
    more_tools.tools.push(ToolId::new("bank.transfer"));
    let mut longer = narrowed(11, 10);
    longer.expires_at = Some(Timestamp(2_000_000));
    let mut endless = narrowed(12, 10);
    endless.expires_at = None;
    let mut unlimited = narrowed(13, 10);
    unlimited.limit = None;
    let mut other_capability = narrowed(14, 10);
    other_capability.capability = "payments".into();
    let mut orphan = narrowed(15, 10);
    orphan.parent = None;
    let mut revoked_parent = parent_grant();
    revoked_parent.revoked_at = Some(JournalSeq(9));

    for (grant, expected) in [
        (more_tools, Widening::Tool(GrantId(10))),
        (longer, Widening::Expiry(GrantId(11))),
        (endless, Widening::Expiry(GrantId(12))),
        (unlimited, Widening::Unit(GrantId(13))),
        (other_capability, Widening::Capability(GrantId(14))),
        (orphan, Widening::NoParent(GrantId(15))),
        (narrowed(16, 100_001), Widening::Limit(GrantId(16))),
    ] {
        assert_eq!(
            shares.attenuate(&AGENT, &parents, &[], &[grant]),
            Err(expected)
        );
    }
    assert_eq!(
        shares.attenuate(&AGENT, &[revoked_parent], &[], &[narrowed(17, 10)]),
        Err(Widening::Revoked(GrantId(17)))
    );

    let mut device = parent_grant();
    device.binding = Binding::Device;
    assert_eq!(
        shares.attenuate(&AGENT, &[device], &[], &[narrowed(18, 10)]),
        Err(Widening::Binding(GrantId(18)))
    );
    assert_eq!(shares, Shares::new());
}

/// N-PRIV-02, division: the limits given to all forks from one parent grant
/// add up to at most the parent's, and what a fork takes is no longer the
/// parent's. A fork whose grants together exceed what is left is refused
/// as a whole.
#[test]
fn n_priv_02_divided_limits_do_not_exceed_the_parent() {
    let parent = parent_grant();
    let parents = [parent.clone()];
    let mut shares = Shares::new();
    assert_eq!(shares.left(&AGENT, &parent), Some(100_000));

    // Twin: two forks divide the limit, 60 000 and 40 000.
    shares
        .attenuate(&AGENT, &parents, &[], &[narrowed(10, 60_000)])
        .unwrap();
    assert_eq!(shares.given(&AGENT, GrantId(1)), 60_000);
    assert_eq!(shares.left(&AGENT, &parent), Some(40_000));

    // A third fork asks for two grants of 30 000 each: the second exceeds
    // what is left, and neither is recorded.
    assert_eq!(
        shares.attenuate(
            &AGENT,
            &parents,
            &[],
            &[narrowed(20, 30_000), narrowed(21, 30_000)]
        ),
        Err(Widening::Limit(GrantId(21)))
    );
    assert_eq!(shares.given(&AGENT, GrantId(1)), 60_000);

    shares
        .attenuate(&AGENT, &parents, &[], &[narrowed(30, 40_000)])
        .unwrap();
    assert_eq!(shares.given(&AGENT, GrantId(1)), 100_000);
    assert_eq!(shares.left(&AGENT, &parent), Some(0));
    assert_eq!(
        shares.attenuate(&AGENT, &parents, &[], &[narrowed(40, 1)]),
        Err(Widening::Limit(GrantId(40)))
    );
}

/// N-PRIV-02, division: a fork cannot take what the parent has already
/// spent. Parent and forks together stay within the parent's limit.
#[test]
fn n_priv_02_a_fork_cannot_take_what_the_parent_spent() {
    let parents = [parent_grant()];
    let spent = [(GrantId(1), 30_000)];
    let mut shares = Shares::new();

    assert_eq!(
        shares.attenuate(&AGENT, &parents, &spent, &[narrowed(10, 70_001)]),
        Err(Widening::Limit(GrantId(10)))
    );
    shares
        .attenuate(&AGENT, &parents, &spent, &[narrowed(11, 70_000)])
        .unwrap();
    // The parent keeps 30 000, which it has spent; nothing more.
    assert_eq!(shares.left(&AGENT, &parents[0]), Some(30_000));
}
