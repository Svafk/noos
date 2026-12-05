//! PAS journal storage on Stoolap.
//!
//! One database directory holds one journal. Each entry is a row: its
//! sequence number, its signed bytes, and the index fields derived from it.
//! Stoolap has no binary type, so byte strings are stored as lowercase
//! hexadecimal text and decoded on read; what `read` returns is exactly what
//! was appended.
//!
//! Nothing here relies on the engine's history (`AS OF`): that history does
//! not survive a restart (see `benchmarks/stoolap-spike.md`). The journal is
//! its own history.
//!
//! Durability: the database is opened with `sync_mode=full`, so a commit
//! returns after the write-ahead log has been synced to the disk.

use std::fmt;
use std::path::Path;

use pas_journal::store::{Index, Store};
use stoolap::{Database, Value};

/// Why the Stoolap store failed.
#[derive(Debug)]
pub enum Error {
    /// The engine reported an error.
    Stoolap(stoolap::Error),
    /// The entry is not the next in sequence; nothing was stored.
    NotNext {
        /// The sequence number asked for.
        seq: u64,
        /// The number of entries held.
        len: u64,
    },
    /// The buffer given to `read` is smaller than the entry.
    BufferTooSmall,
    /// A number does not fit the engine's 64-bit signed integer.
    OutOfRange,
    /// The database holds something this adapter did not write.
    Corrupt(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stoolap(error) => write!(f, "stoolap: {error}"),
            Self::NotNext { seq, len } => {
                write!(f, "entry {seq} is not the next; the store holds {len}")
            }
            Self::BufferTooSmall => f.write_str("buffer smaller than the entry"),
            Self::OutOfRange => f.write_str("number out of the engine's range"),
            Self::Corrupt(what) => write!(f, "database is not a journal store: {what}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<stoolap::Error> for Error {
    fn from(error: stoolap::Error) -> Self {
        Self::Stoolap(error)
    }
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS journal_entries (
    seq             INTEGER PRIMARY KEY,
    bytes           TEXT    NOT NULL,
    kind            INTEGER NOT NULL,
    epoch           INTEGER NOT NULL,
    idempotency_key TEXT,
    digest          TEXT    NOT NULL,
    CHECK (seq >= 0)
)";

fn signed(value: u64) -> Result<i64, Error> {
    i64::try_from(value).map_err(|_| Error::OutOfRange)
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    text
}

/// Decodes lowercase hexadecimal into `out`, which must be exactly half as
/// long as `text`.
fn unhex(text: &[u8], out: &mut [u8]) -> Result<(), Error> {
    fn digit(c: u8) -> Result<u8, Error> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            _ => Err(Error::Corrupt("bytes are not lowercase hexadecimal")),
        }
    }
    for ([high, low], byte) in text.as_chunks::<2>().0.iter().zip(out.iter_mut()) {
        *byte = digit(*high)? << 4 | digit(*low)?;
    }
    Ok(())
}

/// A journal store in one Stoolap database directory.
///
/// Stoolap allows one process to hold a directory open; a second process
/// is refused. Within a process, opening the same directory twice returns
/// the same engine, so a store must be closed before it is opened again.
pub struct StoolapStore {
    db: Database,
}

impl fmt::Debug for StoolapStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoolapStore")
            .field("dsn", &self.db.dsn())
            .finish()
    }
}

impl StoolapStore {
    /// Opens the store in the directory at `path`, creating it if needed.
    pub fn open(path: &Path) -> Result<Self, Error> {
        let dsn = format!("file://{}?sync_mode=full", path.display());
        let db = Database::open(&dsn)?;
        db.execute(SCHEMA, ())?;
        Ok(Self { db })
    }

    /// Closes the store and releases the directory.
    pub fn close(self) -> Result<(), Error> {
        self.db.close()?;
        Ok(())
    }
}

impl Store for StoolapStore {
    type Error = Error;

    fn len(&self) -> Result<u64, Error> {
        let count: i64 = self
            .db
            .query_one("SELECT COUNT(*) FROM journal_entries", ())?;
        u64::try_from(count).map_err(|_| Error::Corrupt("negative count"))
    }

    fn read<'b>(&self, seq: u64, buffer: &'b mut [u8]) -> Result<Option<&'b [u8]>, Error> {
        let Ok(seq) = i64::try_from(seq) else {
            return Ok(None);
        };
        let text: Option<String> = self
            .db
            .query_opt("SELECT bytes FROM journal_entries WHERE seq = $1", (seq,))?;
        let Some(text) = text else {
            return Ok(None);
        };
        if text.len() % 2 != 0 {
            return Err(Error::Corrupt("odd number of hexadecimal digits"));
        }
        let target = buffer
            .get_mut(..text.len() / 2)
            .ok_or(Error::BufferTooSmall)?;
        unhex(text.as_bytes(), target)?;
        Ok(Some(target))
    }

    fn append(&mut self, seq: u64, bytes: &[u8], index: &Index) -> Result<(), Error> {
        let row = signed(seq)?;
        let epoch = signed(index.epoch)?;
        let kind = signed(index.kind.code())?;
        let key = index.key.map_or_else(
            || Value::null(stoolap::DataType::Text),
            |key| Value::text(hex(&key.0)),
        );

        let mut transaction = self.db.begin()?;
        let outcome = (|| -> Result<(), Error> {
            let count: i64 = transaction.query_one("SELECT COUNT(*) FROM journal_entries", ())?;
            if count != row {
                let len = u64::try_from(count).map_err(|_| Error::Corrupt("negative count"))?;
                return Err(Error::NotNext { seq, len });
            }
            transaction.execute(
                "INSERT INTO journal_entries (seq, bytes, kind, epoch, idempotency_key, digest)
                 VALUES ($1, $2, $3, $4, $5, $6)",
                (row, hex(bytes), kind, epoch, key, hex(&index.digest.0)),
            )?;
            Ok(())
        })();
        match outcome {
            Ok(()) => {
                transaction.commit()?;
                Ok(())
            }
            Err(error) => {
                transaction.rollback()?;
                Err(error)
            }
        }
    }
}
