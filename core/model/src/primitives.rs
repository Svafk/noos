//! Primitives shared by the state model and the journal.
//!
//! Nothing in this module allocates.

use minicbor::decode::{self, Decoder};
use minicbor::encode::{self, Encoder, Write};
use minicbor::{Decode, Encode};

/// Defines a fixed-length byte string newtype, encoded as a CBOR byte string
/// of exactly that length.
macro_rules! byte_array {
    ($(#[$doc:meta])* $name:ident, $len:literal) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub [u8; $len]);

        impl $name {
            /// Length of the value in bytes.
            pub const LEN: usize = $len;
        }

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($name), "("))?;
                for byte in &self.0 {
                    write!(f, "{byte:02x}")?;
                }
                f.write_str(")")
            }
        }

        impl<C> Encode<C> for $name {
            fn encode<W: Write>(
                &self,
                e: &mut Encoder<W>,
                _: &mut C,
            ) -> Result<(), encode::Error<W::Error>> {
                e.bytes(&self.0)?.ok()
            }
        }

        impl<'b, C> Decode<'b, C> for $name {
            fn decode(d: &mut Decoder<'b>, _: &mut C) -> Result<Self, decode::Error> {
                let position = d.position();
                <[u8; $len]>::try_from(d.bytes()?).map($name).map_err(|_| {
                    decode::Error::message(concat!(
                        stringify!($name),
                        " must be a byte string of ",
                        stringify!($len),
                        " bytes"
                    ))
                    .at(position)
                })
            }
        }
    };
}

byte_array!(
    /// A SHA-256 digest of the exact bytes of the object it names.
    Digest,
    32
);

impl Digest {
    /// The digest of the given bytes.
    pub fn of(bytes: &[u8]) -> Digest {
        use sha2::Digest as _;
        Digest(sha2::Sha256::digest(bytes).into())
    }
}

byte_array!(
    /// The stable identity of an agent across hosts and epochs.
    ///
    /// How the value is derived from the owner's keys is defined with the
    /// journal and the lease, not here.
    AgentId,
    32
);

byte_array!(
    /// The key under which an effect is attempted, and under which a repeated
    /// attempt is recognised as the same effect.
    IdempotencyKey,
    16
);

/// Milliseconds since 1970-01-01T00:00:00Z, without leap seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Encode, Decode)]
#[cbor(transparent)]
pub struct Timestamp(#[n(0)] pub u64);

/// The sequence number of an entry in the agent's journal.
///
/// State refers to the journal by sequence number, so that every recorded
/// fact can be traced to the signed entry that established it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Encode, Decode)]
#[cbor(transparent)]
pub struct JournalSeq(#[n(0)] pub u64);

/// The declared retry behaviour of a tool.
///
/// The class decides what a runtime may do with an intent that has no
/// recorded result, which is the situation a migration can leave behind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Encode, Decode)]
#[cbor(index_only)]
pub enum EffectClass {
    /// The call changes nothing outside the agent. It may be repeated freely.
    #[n(0)]
    PureRead,
    /// Repeating the call under the same idempotency key has the effect of
    /// one call. It may be retried under that key.
    #[n(1)]
    Idempotent,
    /// The call cannot be made idempotent, and a declared compensating call
    /// undoes it. It may be retried after compensation.
    #[n(2)]
    Compensable,
    /// The call is neither idempotent nor compensable. It is never retried
    /// automatically; an unresolved intent stops for a human decision.
    #[n(3)]
    AtMostOnce,
}

impl EffectClass {
    /// The class of a tool that declares none. What is not known to be
    /// repeatable is never repeated automatically.
    pub const UNDECLARED: EffectClass = EffectClass::AtMostOnce;

    /// The integer the class is encoded as.
    pub const fn code(self) -> u8 {
        match self {
            EffectClass::PureRead => 0,
            EffectClass::Idempotent => 1,
            EffectClass::Compensable => 2,
            EffectClass::AtMostOnce => 3,
        }
    }

    /// The class an integer encodes, if it encodes one.
    pub const fn from_code(code: u8) -> Option<EffectClass> {
        match code {
            0 => Some(EffectClass::PureRead),
            1 => Some(EffectClass::Idempotent),
            2 => Some(EffectClass::Compensable),
            3 => Some(EffectClass::AtMostOnce),
            _ => None,
        }
    }

    /// Whether a runtime may repeat an attempt without asking a human.
    pub const fn retryable(self) -> bool {
        !matches!(self, EffectClass::AtMostOnce)
    }
}

/// How a piece of agent state relates to a migration.
///
/// The classification is a property of the schema, not a value carried in
/// it: every field of the model is portable, rebuildable state appears as
/// its recipe, and bound state has no field at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Portability {
    /// Carried in a package and meaningful on any conforming runtime.
    Portable,
    /// Derived state. Its source and recipe are carried and the destination
    /// recomputes it.
    Rebuildable,
    /// Tied to one model, provider, account or device. It is declared and
    /// never carried.
    Bound,
}
