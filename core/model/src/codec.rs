//! Strict decoding.
//!
//! The schema is closed and its encoding is deterministic: a value has one
//! valid byte representation. [`decode_strict`] enforces both properties
//! with one check. It decodes the input, encodes the result again and
//! compares the two byte for byte. An unknown field, an unknown variant in an
//! optional position, a duplicate or misordered map key, a length that is not
//! in its shortest form, an indefinite length and trailing bytes all make the
//! comparison fail, because the encoder never produces them.
//!
//! The comparison writes into the input instead of a buffer, so it does not
//! allocate.
//!
//! Before that, the input passes `pas_cbor::validate`, the acceptance test
//! of the journal for anything that is hashed or signed. The two checks
//! overlap on purpose: they share no code, and an input on which they
//! disagree is a defect in one of them.
//!
//! This check accepts or rejects bytes as a value of the schema. It is not a
//! signature check: signatures are verified over the stored bytes.

use core::fmt;

use minicbor::encode::Write;
use minicbor::{Decode, Decoder, Encode, Encoder};

/// Why [`decode_strict`] rejected its input.
#[derive(Debug)]
pub enum StrictError {
    /// The input is not one deterministically encoded data item, by the
    /// rules that apply to everything that is hashed or signed.
    NotDeterministic(pas_cbor::Error),
    /// The input is not a value of the expected type.
    Malformed(minicbor::decode::Error),
    /// The input decodes, but is not the one valid encoding of the value. It
    /// holds something the schema does not define, or encodes it in a
    /// non-deterministic way. `offset` is where the encodings first differ.
    NotCanonical {
        /// Byte offset of the first difference.
        offset: usize,
    },
}

impl fmt::Display for StrictError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StrictError::NotDeterministic(error) => {
                write!(f, "input is not deterministic CBOR: {error:?}")
            }
            StrictError::Malformed(error) => write!(f, "malformed input: {error}"),
            StrictError::NotCanonical { offset } => {
                write!(f, "input is not the canonical encoding (offset {offset})")
            }
        }
    }
}

impl core::error::Error for StrictError {}

/// A writer that compares what is written with an expected byte string.
///
/// `offset` counts the bytes that matched so far; after a failed write it is
/// the offset of the first difference.
struct Comparing<'a> {
    expected: &'a [u8],
    offset: usize,
}

/// The written bytes differ from the expected ones.
struct Mismatch;

impl Write for Comparing<'_> {
    type Error = Mismatch;

    fn write_all(&mut self, buf: &[u8]) -> Result<(), Mismatch> {
        let rest = &self.expected[self.offset..];
        let common = rest.iter().zip(buf).take_while(|(a, b)| a == b).count();
        self.offset += common;
        if common < buf.len() {
            return Err(Mismatch);
        }
        Ok(())
    }
}

/// Decodes `bytes` as a `T` and accepts it only if `bytes` is exactly the
/// encoding this implementation produces for that value.
pub fn decode_strict<'b, T>(bytes: &'b [u8]) -> Result<T, StrictError>
where
    T: Decode<'b, ()> + Encode<()>,
{
    pas_cbor::validate(bytes).map_err(StrictError::NotDeterministic)?;
    let value: T = Decoder::new(bytes)
        .decode()
        .map_err(StrictError::Malformed)?;
    let mut encoder = Encoder::new(Comparing {
        expected: bytes,
        offset: 0,
    });
    let complete = encoder.encode(&value).is_ok();
    let offset = encoder.writer().offset;
    if !complete || offset != bytes.len() {
        return Err(StrictError::NotCanonical { offset });
    }
    Ok(value)
}

/// Encodes a value to its one valid byte representation.
#[cfg(feature = "alloc")]
pub fn encode<T: Encode<()>>(value: &T) -> alloc::vec::Vec<u8> {
    match minicbor::to_vec(value) {
        Ok(bytes) => bytes,
        // Writing to a vector cannot fail, and no type of this crate returns
        // an error from its encoder.
        Err(_) => unreachable!("encoding a model value into memory failed"),
    }
}
