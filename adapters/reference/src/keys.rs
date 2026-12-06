//! Keys, the agent's genesis and the artefact of the scenario.
//!
//! Every key here is derived from a seed that the caller passes in, or, for
//! the source, from the scenario's fixed writer. They protect nothing and
//! exist so that a test is repeatable.

use core::convert::Infallible;

use ed25519_dalek::SigningKey;
use hpke::kem::X25519HkdfSha256;
use hpke::rand_core::{TryCryptoRng, TryRng};
use hpke::{Kem, Serializable};
use pas_journal::chain::Position;
use pas_journal::envelope::Signer;
use pas_model::Digest;
use pas_package::Destination;
use sha2::{Digest as _, Sha256};

/// The requisition's PDF, as far as the runtime cares. The state names it
/// by digest and size, and the package carries it.
pub const PDF: &[u8] = b"%PDF-1.7 requisition PR-1042 (reference runtime test content)";

/// The SHA-256 of `bytes`.
pub fn sha256(bytes: &[u8]) -> Digest {
    Digest(Sha256::digest(bytes).into())
}

/// The key the source writes the journal with: the scenario's writer.
pub fn source() -> SigningKey {
    enterprise_procurement::signed::writer()
}

/// The genesis of the agent's journal: the scenario's agent and first
/// writer, in epoch 1, with the lease authority whose key is `authority`.
pub fn genesis(authority: [u8; 32]) -> Position {
    enterprise_procurement::signed::genesis().with_authority(authority)
}

/// The keys of a destination.
pub struct Keys {
    /// The key it signs the journal with once it holds the lease.
    pub signer: SigningKey,
    /// The X25519 secret key packages for it are encrypted to.
    pub secret: [u8; 32],
    /// Its two public keys, as a package names them.
    pub destination: Destination,
}

impl Keys {
    /// The keys derived from `seed`: the seed is the Ed25519 secret key,
    /// and the X25519 key pair is derived from it with the HPKE KEM's
    /// `DeriveKeyPair`.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let signer = SigningKey::from_bytes(seed);
        let (secret, public) = X25519HkdfSha256::derive_keypair(seed);
        let mut s = [0u8; 32];
        let mut p = [0u8; 32];
        s.copy_from_slice(&secret.to_bytes());
        p.copy_from_slice(&public.to_bytes());
        let destination = Destination {
            signing: Signer::public_key(&signer),
            encryption: p,
        };
        Self {
            signer,
            secret: s,
            destination,
        }
    }
}

/// Randomness from the operating system.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsRng;

impl TryRng for OsRng {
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
        // A runtime without randomness must not seal a package or sign a
        // credential request; there is nothing sensible to go on with.
        getrandom::fill(dst).expect("the operating system's randomness");
        Ok(())
    }
}

impl TryCryptoRng for OsRng {}

/// Sixteen fresh random bytes.
pub fn random16() -> [u8; 16] {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("the operating system's randomness");
    bytes
}
