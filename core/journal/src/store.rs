//! The storage trait, and a fixed-capacity store in memory.
//!
//! Storage holds signed entries as opaque bytes, by sequence number. It
//! does not decode them, sign them or decide whether they are valid: the
//! journal does that, and verifies again whatever storage returns. A storage
//! engine is therefore replaceable, and two engines that hold the same
//! journal hold the same bytes.

use pas_model::{Digest, IdempotencyKey};

use crate::entry::{Body, Kind, Sealed};

/// Fields of an entry that storage may keep beside the bytes, for lookup.
///
/// They are derived from the signed bytes and carry no authority: anything
/// read back through them is verified from the bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Index {
    /// The kind of the entry.
    pub kind: Kind,
    /// The epoch the entry was written in.
    pub epoch: u64,
    /// The idempotency key, for an action intent or an action result.
    pub key: Option<IdempotencyKey>,
    /// The hash of the signed bytes.
    pub digest: Digest,
}

impl Index {
    /// The index fields of a verified entry.
    pub fn of(sealed: &Sealed<'_>) -> Self {
        Self {
            kind: sealed.entry.kind(),
            epoch: sealed.entry.header.epoch,
            key: match sealed.entry.body {
                Body::ActionIntent { key, .. } | Body::ActionResult { key, .. } => Some(key),
                _ => None,
            },
            digest: sealed.digest,
        }
    }
}

/// Append-only storage for the signed entries of one journal.
pub trait Store {
    /// Why the storage engine failed.
    type Error;

    /// The number of entries held.
    fn len(&self) -> Result<u64, Self::Error>;

    /// Whether no entry is held.
    fn is_empty(&self) -> Result<bool, Self::Error> {
        Ok(self.len()? == 0)
    }

    /// Copies the signed bytes of entry `seq` into `buffer` and returns
    /// them, or `None` if there is no such entry.
    ///
    /// If `buffer` is shorter than the entry, the implementation MUST fail
    /// with an error. It MUST NOT return part of the entry: a cut entry
    /// would be rejected as invalid, which reports a fault of the caller as
    /// a fault of the journal.
    ///
    /// A buffer of [`MAX_ENTRY_LEN`](crate::chain::MAX_ENTRY_LEN) bytes
    /// holds any valid entry. An implementation MAY also fail for a stored
    /// entry longer than that, which no verifier accepts.
    fn read<'b>(&self, seq: u64, buffer: &'b mut [u8]) -> Result<Option<&'b [u8]>, Self::Error>;

    /// Durably appends the signed bytes of entry `seq`.
    ///
    /// The implementation MUST fail, and store nothing, unless `seq` is
    /// equal to [`Store::len`]: an entry is never overwritten and no gap is
    /// left. When it returns `Ok` the entry survives a crash.
    fn append(&mut self, seq: u64, bytes: &[u8], index: &Index) -> Result<(), Self::Error>;
}

impl<S: Store + ?Sized> Store for &mut S {
    type Error = S::Error;

    fn len(&self) -> Result<u64, Self::Error> {
        (**self).len()
    }

    fn read<'b>(&self, seq: u64, buffer: &'b mut [u8]) -> Result<Option<&'b [u8]>, Self::Error> {
        (**self).read(seq, buffer)
    }

    fn append(&mut self, seq: u64, bytes: &[u8], index: &Index) -> Result<(), Self::Error> {
        (**self).append(seq, bytes, index)
    }
}

/// Why a [`MemoryStore`] failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryError {
    /// The store has no room for the entry.
    Full,
    /// The entry is not the next in sequence.
    NotNext,
    /// The buffer given to `read` is smaller than the entry.
    BufferTooSmall,
}

impl core::fmt::Display for MemoryError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Full => "store is full",
            Self::NotNext => "entry is not the next in sequence",
            Self::BufferTooSmall => "buffer smaller than the entry",
        })
    }
}

impl core::error::Error for MemoryError {}

/// A store in memory, for up to `ENTRIES` entries of `BYTES` bytes in
/// total. It does not allocate and keeps nothing across a restart.
#[derive(Debug, Clone)]
pub struct MemoryStore<const BYTES: usize, const ENTRIES: usize> {
    bytes: [u8; BYTES],
    /// The offset in `bytes` at which each entry ends.
    ends: [usize; ENTRIES],
    count: usize,
}

impl<const BYTES: usize, const ENTRIES: usize> MemoryStore<BYTES, ENTRIES> {
    /// An empty store.
    pub const fn new() -> Self {
        Self {
            bytes: [0; BYTES],
            ends: [0; ENTRIES],
            count: 0,
        }
    }

    fn used(&self) -> usize {
        match self.count {
            0 => 0,
            count => self.ends[count - 1],
        }
    }
}

impl<const BYTES: usize, const ENTRIES: usize> Default for MemoryStore<BYTES, ENTRIES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const BYTES: usize, const ENTRIES: usize> Store for MemoryStore<BYTES, ENTRIES> {
    type Error = MemoryError;

    fn len(&self) -> Result<u64, MemoryError> {
        Ok(self.count as u64)
    }

    fn read<'b>(&self, seq: u64, buffer: &'b mut [u8]) -> Result<Option<&'b [u8]>, MemoryError> {
        let Some(index) = usize::try_from(seq)
            .ok()
            .filter(|index| *index < self.count)
        else {
            return Ok(None);
        };
        let start = if index == 0 { 0 } else { self.ends[index - 1] };
        let entry = &self.bytes[start..self.ends[index]];
        let target = buffer
            .get_mut(..entry.len())
            .ok_or(MemoryError::BufferTooSmall)?;
        target.copy_from_slice(entry);
        Ok(Some(target))
    }

    fn append(&mut self, seq: u64, bytes: &[u8], _: &Index) -> Result<(), MemoryError> {
        if seq != self.count as u64 {
            return Err(MemoryError::NotNext);
        }
        let start = self.used();
        let end = start
            .checked_add(bytes.len())
            .filter(|end| *end <= BYTES && self.count < ENTRIES)
            .ok_or(MemoryError::Full)?;
        self.bytes[start..end].copy_from_slice(bytes);
        self.ends[self.count] = end;
        self.count += 1;
        Ok(())
    }
}
