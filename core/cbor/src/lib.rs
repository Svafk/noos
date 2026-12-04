//! Deterministic CBOR for the signed core.
//!
//! This is a strict codec for the subset of CBOR that PAS signs. It
//! implements the core deterministic encoding requirements of RFC 8949,
//! section 4.2, together with the additional rules of the PAS journal
//! specification (`specification/journal.md`, section 2):
//!
//! - integers, byte strings, text strings, arrays, maps, `false`, `true` and
//!   `null` are the only data items;
//! - every length and integer uses the shortest form;
//! - indefinite lengths, tags, floating-point values and other simple values
//!   are rejected;
//! - map keys are integers or text strings, sorted by the bytewise
//!   lexicographic order of their encodings, with no duplicates;
//! - integers lie in the range of a signed 64-bit integer, or of an unsigned
//!   64-bit integer when non-negative;
//! - nesting is at most [`MAX_DEPTH`] levels deep.
//!
//! The decoder never accepts an encoding that the encoder would not produce,
//! so a given value has exactly one accepted byte sequence. Neither side
//! allocates.

#![no_std]

/// The deepest nesting of arrays and maps that is accepted.
///
/// A scalar at the top level has depth 0; each enclosing array or map adds
/// one.
pub const MAX_DEPTH: usize = 16;

const MAJOR_UNSIGNED: u8 = 0;
const MAJOR_NEGATIVE: u8 = 1;
const MAJOR_BYTES: u8 = 2;
const MAJOR_TEXT: u8 = 3;
const MAJOR_ARRAY: u8 = 4;
const MAJOR_MAP: u8 = 5;
const MAJOR_TAG: u8 = 6;
const MAJOR_SIMPLE: u8 = 7;

const SIMPLE_FALSE: u8 = 20;
const SIMPLE_TRUE: u8 = 21;
const SIMPLE_NULL: u8 = 22;

/// Why a byte sequence was rejected, or why a value could not be encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The input ended inside a data item.
    Truncated,
    /// Bytes follow the data item where none are allowed.
    TrailingBytes,
    /// A length or an integer is not in its shortest form.
    NonShortest,
    /// An indefinite-length item or a break code.
    Indefinite,
    /// An additional-information value that CBOR reserves (28 to 30).
    Reserved,
    /// A tag. The signed core does not use tags.
    Tag,
    /// A floating-point value. The signed core does not use them.
    Float,
    /// A simple value other than `false`, `true` and `null`.
    UnsupportedSimple,
    /// An integer outside the accepted range.
    IntegerRange,
    /// A text string that is not valid UTF-8.
    InvalidUtf8,
    /// A map key that is neither an integer nor a text string.
    KeyType,
    /// A map key that sorts before the key preceding it.
    KeyOrder,
    /// A map key that occurs twice.
    DuplicateKey,
    /// Arrays and maps nested more than [`MAX_DEPTH`] levels deep.
    DepthExceeded,
    /// The data item is not of the type the caller asked for.
    UnexpectedType,
    /// The output buffer is too small.
    BufferFull,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Truncated => "input ends inside a data item",
            Self::TrailingBytes => "bytes follow the data item",
            Self::NonShortest => "length or integer not in shortest form",
            Self::Indefinite => "indefinite-length item",
            Self::Reserved => "reserved additional information",
            Self::Tag => "tags are not allowed",
            Self::Float => "floating-point values are not allowed",
            Self::UnsupportedSimple => "simple value other than false, true, null",
            Self::IntegerRange => "integer out of range",
            Self::InvalidUtf8 => "text string is not valid UTF-8",
            Self::KeyType => "map key is neither an integer nor a text string",
            Self::KeyOrder => "map keys are not sorted",
            Self::DuplicateKey => "duplicate map key",
            Self::DepthExceeded => "nesting too deep",
            Self::UnexpectedType => "data item of an unexpected type",
            Self::BufferFull => "output buffer too small",
        })
    }
}

impl core::error::Error for Error {}

/// The type of a data item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A non-negative integer.
    Unsigned,
    /// A negative integer.
    Negative,
    /// A byte string.
    Bytes,
    /// A text string.
    Text,
    /// An array.
    Array,
    /// A map.
    Map,
    /// `false` or `true`.
    Bool,
    /// `null`.
    Null,
}

/// The decoded head of a data item.
#[derive(Debug, Clone, Copy)]
enum Head {
    Unsigned(u64),
    /// The argument `n` of a negative integer; the value is `-1 - n`.
    Negative(u64),
    Bytes(usize),
    Text(usize),
    Array(u64),
    Map(u64),
    Bool(bool),
    Null,
}

impl Head {
    fn kind(self) -> Kind {
        match self {
            Self::Unsigned(_) => Kind::Unsigned,
            Self::Negative(_) => Kind::Negative,
            Self::Bytes(_) => Kind::Bytes,
            Self::Text(_) => Kind::Text,
            Self::Array(_) => Kind::Array,
            Self::Map(_) => Kind::Map,
            Self::Bool(_) => Kind::Bool,
            Self::Null => Kind::Null,
        }
    }
}

/// Checks that `bytes` is exactly one deterministically encoded data item.
///
/// This is the acceptance test for anything that is hashed or signed.
pub fn validate(bytes: &[u8]) -> Result<(), Error> {
    let mut decoder = Decoder::new(bytes);
    decoder.skip()?;
    decoder.end()
}

/// A pull decoder over a byte slice.
///
/// Every method checks the shortest-form rule and rejects the items the
/// signed core does not use. The ordering of map keys is checked by
/// [`Decoder::skip`] and [`validate`], not by [`Decoder::map`]: a caller that
/// walks a map by hand validates the enclosing item first.
#[derive(Debug, Clone)]
pub struct Decoder<'a> {
    input: &'a [u8],
    position: usize,
}

impl<'a> Decoder<'a> {
    /// Starts decoding at the beginning of `input`.
    pub fn new(input: &'a [u8]) -> Self {
        Self { input, position: 0 }
    }

    /// The number of bytes consumed so far.
    pub fn position(&self) -> usize {
        self.position
    }

    /// Succeeds only if all input has been consumed.
    pub fn end(&self) -> Result<(), Error> {
        if self.position == self.input.len() {
            Ok(())
        } else {
            Err(Error::TrailingBytes)
        }
    }

    /// The type of the next data item, without consuming it.
    pub fn peek(&self) -> Result<Kind, Error> {
        self.clone().head().map(Head::kind)
    }

    /// Reads a non-negative integer.
    pub fn u64(&mut self) -> Result<u64, Error> {
        match self.head()? {
            Head::Unsigned(value) => Ok(value),
            _ => Err(Error::UnexpectedType),
        }
    }

    /// Reads an integer of either sign.
    pub fn i64(&mut self) -> Result<i64, Error> {
        match self.head()? {
            Head::Unsigned(value) => i64::try_from(value).map_err(|_| Error::IntegerRange),
            // `head` has checked that the argument fits, so this cannot wrap.
            Head::Negative(argument) => Ok(-1 - argument as i64),
            _ => Err(Error::UnexpectedType),
        }
    }

    /// Reads a byte string.
    pub fn bytes(&mut self) -> Result<&'a [u8], Error> {
        match self.head()? {
            Head::Bytes(length) => self.take(length),
            _ => Err(Error::UnexpectedType),
        }
    }

    /// Reads a byte string of exactly `N` bytes.
    pub fn bytes_exact<const N: usize>(&mut self) -> Result<&'a [u8; N], Error> {
        self.bytes()?.try_into().map_err(|_| Error::UnexpectedType)
    }

    /// Reads a text string.
    pub fn str(&mut self) -> Result<&'a str, Error> {
        match self.head()? {
            Head::Text(length) => {
                core::str::from_utf8(self.take(length)?).map_err(|_| Error::InvalidUtf8)
            }
            _ => Err(Error::UnexpectedType),
        }
    }

    /// Reads the head of an array and returns its number of elements.
    pub fn array(&mut self) -> Result<u64, Error> {
        match self.head()? {
            Head::Array(count) => Ok(count),
            _ => Err(Error::UnexpectedType),
        }
    }

    /// Reads the head of a map and returns its number of key-value pairs.
    pub fn map(&mut self) -> Result<u64, Error> {
        match self.head()? {
            Head::Map(count) => Ok(count),
            _ => Err(Error::UnexpectedType),
        }
    }

    /// Reads a boolean.
    pub fn bool(&mut self) -> Result<bool, Error> {
        match self.head()? {
            Head::Bool(value) => Ok(value),
            _ => Err(Error::UnexpectedType),
        }
    }

    /// Reads `null`.
    pub fn null(&mut self) -> Result<(), Error> {
        match self.head()? {
            Head::Null => Ok(()),
            _ => Err(Error::UnexpectedType),
        }
    }

    /// Consumes one whole data item, checking every rule on the way, and
    /// returns its encoding.
    pub fn skip(&mut self) -> Result<&'a [u8], Error> {
        let start = self.position;
        self.skip_nested(0)?;
        Ok(&self.input[start..self.position])
    }

    fn skip_nested(&mut self, depth: usize) -> Result<(), Error> {
        match self.head()? {
            Head::Unsigned(_) | Head::Negative(_) | Head::Bool(_) | Head::Null => Ok(()),
            Head::Bytes(length) => self.take(length).map(|_| ()),
            Head::Text(length) => core::str::from_utf8(self.take(length)?)
                .map(|_| ())
                .map_err(|_| Error::InvalidUtf8),
            Head::Array(count) => {
                if depth == MAX_DEPTH {
                    return Err(Error::DepthExceeded);
                }
                for _ in 0..count {
                    self.skip_nested(depth + 1)?;
                }
                Ok(())
            }
            Head::Map(count) => {
                if depth == MAX_DEPTH {
                    return Err(Error::DepthExceeded);
                }
                let mut previous: Option<&[u8]> = None;
                for _ in 0..count {
                    let key = self.skip_key()?;
                    if let Some(previous) = previous {
                        match previous.cmp(key) {
                            core::cmp::Ordering::Less => {}
                            core::cmp::Ordering::Equal => return Err(Error::DuplicateKey),
                            core::cmp::Ordering::Greater => return Err(Error::KeyOrder),
                        }
                    }
                    previous = Some(key);
                    self.skip_nested(depth + 1)?;
                }
                Ok(())
            }
        }
    }

    /// Consumes a map key and returns its encoding.
    fn skip_key(&mut self) -> Result<&'a [u8], Error> {
        let start = self.position;
        match self.head()? {
            Head::Unsigned(_) | Head::Negative(_) => {}
            Head::Text(length) => {
                core::str::from_utf8(self.take(length)?).map_err(|_| Error::InvalidUtf8)?;
            }
            _ => return Err(Error::KeyType),
        }
        Ok(&self.input[start..self.position])
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], Error> {
        let end = self
            .position
            .checked_add(length)
            .filter(|end| *end <= self.input.len())
            .ok_or(Error::Truncated)?;
        let slice = &self.input[self.position..end];
        self.position = end;
        Ok(slice)
    }

    fn byte(&mut self) -> Result<u8, Error> {
        self.take(1).map(|slice| slice[0])
    }

    fn head(&mut self) -> Result<Head, Error> {
        let initial = self.byte()?;
        let major = initial >> 5;
        let info = initial & 0x1f;

        if major == MAJOR_SIMPLE {
            return match info {
                SIMPLE_FALSE => Ok(Head::Bool(false)),
                SIMPLE_TRUE => Ok(Head::Bool(true)),
                SIMPLE_NULL => Ok(Head::Null),
                25..=27 => Err(Error::Float),
                28..=30 => Err(Error::Reserved),
                31 => Err(Error::Indefinite),
                _ => Err(Error::UnsupportedSimple),
            };
        }

        let argument = match info {
            0..=23 => u64::from(info),
            24 => self.argument::<1>(24)?,
            25 => self.argument::<2>(1 << 8)?,
            26 => self.argument::<4>(1 << 16)?,
            27 => self.argument::<8>(1 << 32)?,
            28..=30 => return Err(Error::Reserved),
            _ => return Err(Error::Indefinite),
        };

        match major {
            MAJOR_UNSIGNED => Ok(Head::Unsigned(argument)),
            MAJOR_NEGATIVE => {
                if argument > i64::MAX as u64 {
                    Err(Error::IntegerRange)
                } else {
                    Ok(Head::Negative(argument))
                }
            }
            // A length that does not fit `usize` cannot be backed by input.
            MAJOR_BYTES => usize::try_from(argument)
                .map(Head::Bytes)
                .map_err(|_| Error::Truncated),
            MAJOR_TEXT => usize::try_from(argument)
                .map(Head::Text)
                .map_err(|_| Error::Truncated),
            MAJOR_ARRAY => Ok(Head::Array(argument)),
            MAJOR_MAP => Ok(Head::Map(argument)),
            MAJOR_TAG => Err(Error::Tag),
            _ => unreachable!("a major type is three bits and 7 is handled above"),
        }
    }

    /// Reads an `N`-byte big-endian argument and rejects it if a shorter
    /// form could have carried it, that is, if it is below `minimum`.
    fn argument<const N: usize>(&mut self, minimum: u64) -> Result<u64, Error> {
        let mut wide = [0u8; 8];
        wide[8 - N..].copy_from_slice(self.take(N)?);
        let value = u64::from_be_bytes(wide);
        if value < minimum {
            Err(Error::NonShortest)
        } else {
            Ok(value)
        }
    }
}

/// Encodes the head of a data item into `out` and returns its length.
///
/// A head is at most nine bytes long.
fn encode_head(major: u8, argument: u64, out: &mut [u8; 9]) -> usize {
    let major = major << 5;
    let bytes = argument.to_be_bytes();
    let (info, tail): (u8, &[u8]) = match argument {
        0..=23 => (argument as u8, &[]),
        24..=0xff => (24, &bytes[7..]),
        0x100..=0xffff => (25, &bytes[6..]),
        0x1_0000..=0xffff_ffff => (26, &bytes[4..]),
        _ => (27, &bytes[..]),
    };
    out[0] = major | info;
    out[1..=tail.len()].copy_from_slice(tail);
    1 + tail.len()
}

/// Encodes the head of a byte string of `length` bytes.
pub fn bytes_head(length: usize, out: &mut [u8; 9]) -> usize {
    encode_head(MAJOR_BYTES, length as u64, out)
}

/// An encoder that writes into a caller-provided buffer.
///
/// Integers and lengths are always written in their shortest form. The
/// caller is responsible for writing as many items as an array or map head
/// announces, and for writing map keys in sorted order; [`validate`] checks
/// both on the result.
#[derive(Debug)]
pub struct Encoder<'a> {
    buffer: &'a mut [u8],
    length: usize,
}

impl<'a> Encoder<'a> {
    /// Starts encoding at the beginning of `buffer`.
    pub fn new(buffer: &'a mut [u8]) -> Self {
        Self { buffer, length: 0 }
    }

    /// The number of bytes written so far.
    pub fn len(&self) -> usize {
        self.length
    }

    /// Whether nothing has been written yet.
    pub fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// The bytes written so far.
    pub fn as_bytes(&self) -> &[u8] {
        &self.buffer[..self.length]
    }

    /// Ends encoding and returns the bytes written.
    pub fn finish(self) -> &'a [u8] {
        &self.buffer[..self.length]
    }

    /// Writes a non-negative integer.
    pub fn u64(&mut self, value: u64) -> Result<(), Error> {
        self.head(MAJOR_UNSIGNED, value)
    }

    /// Writes an integer of either sign.
    pub fn i64(&mut self, value: i64) -> Result<(), Error> {
        if value >= 0 {
            self.head(MAJOR_UNSIGNED, value as u64)
        } else {
            // -1 - value, computed without overflow for i64::MIN.
            self.head(MAJOR_NEGATIVE, !(value as u64))
        }
    }

    /// Writes a byte string.
    pub fn bytes(&mut self, value: &[u8]) -> Result<(), Error> {
        self.head(MAJOR_BYTES, value.len() as u64)?;
        self.raw(value)
    }

    /// Writes a text string.
    pub fn str(&mut self, value: &str) -> Result<(), Error> {
        self.head(MAJOR_TEXT, value.len() as u64)?;
        self.raw(value.as_bytes())
    }

    /// Writes the head of an array of `count` elements.
    pub fn array(&mut self, count: u64) -> Result<(), Error> {
        self.head(MAJOR_ARRAY, count)
    }

    /// Writes the head of a map of `count` key-value pairs.
    pub fn map(&mut self, count: u64) -> Result<(), Error> {
        self.head(MAJOR_MAP, count)
    }

    /// Writes a boolean.
    pub fn bool(&mut self, value: bool) -> Result<(), Error> {
        let simple = if value { SIMPLE_TRUE } else { SIMPLE_FALSE };
        self.raw(&[MAJOR_SIMPLE << 5 | simple])
    }

    /// Writes `null`.
    pub fn null(&mut self) -> Result<(), Error> {
        self.raw(&[MAJOR_SIMPLE << 5 | SIMPLE_NULL])
    }

    /// Writes bytes that already are an encoded data item, or part of one.
    ///
    /// The bytes are copied as they are and nothing about them is checked.
    pub fn raw(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let end = self
            .length
            .checked_add(bytes.len())
            .filter(|end| *end <= self.buffer.len())
            .ok_or(Error::BufferFull)?;
        self.buffer[self.length..end].copy_from_slice(bytes);
        self.length = end;
        Ok(())
    }

    fn head(&mut self, major: u8, argument: u64) -> Result<(), Error> {
        let mut head = [0u8; 9];
        let length = encode_head(major, argument, &mut head);
        self.raw(&head[..length])
    }
}
