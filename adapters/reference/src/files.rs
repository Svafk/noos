//! Files that are replaced whole: a crash leaves the old content or the new
//! one, never a mix (PAS-0003, steps 6 and 7).

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;

use pas_package::format::PACKAGE_ID_LEN;

/// Writes `bytes` to `path`: to a temporary file next to it first, synced,
/// then renamed over `path`, and the directory synced.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let directory = path.parent().unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no file name"))?;
    let mut temporary = name.to_os_string();
    temporary.push(".partial");
    let temporary = directory.join(temporary);
    {
        let mut file = File::create(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    fs::rename(&temporary, path)?;
    File::open(directory)?.sync_all()
}

/// What a destination accepted before for the agent: the highest epoch and
/// the package identifiers (PAS-0003, step 9).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Accepted {
    /// The highest epoch of an accepted package.
    pub highest_epoch: Option<u64>,
    /// The identifiers of accepted packages.
    pub packages: Vec<[u8; PACKAGE_ID_LEN]>,
}

impl Accepted {
    /// Reads the record at `path`; an absent file is an empty record.
    ///
    /// The file is eight bytes of the highest epoch, big-endian, followed
    /// by the identifiers; an empty file means nothing was accepted.
    pub fn load(path: &Path) -> io::Result<Self> {
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => return Err(error),
        };
        if bytes.is_empty() {
            return Ok(Self::default());
        }
        let malformed = || io::Error::new(io::ErrorKind::InvalidData, "accepted record");
        let (epoch, ids) = bytes.split_first_chunk::<8>().ok_or_else(malformed)?;
        let (ids, rest) = ids.as_chunks::<PACKAGE_ID_LEN>();
        if !rest.is_empty() {
            return Err(malformed());
        }
        Ok(Self {
            highest_epoch: Some(u64::from_be_bytes(*epoch)),
            packages: ids.to_vec(),
        })
    }

    /// Adds a package accepted in `epoch` and writes the record to `path`.
    pub fn record(&mut self, path: &Path, id: [u8; PACKAGE_ID_LEN], epoch: u64) -> io::Result<()> {
        self.packages.push(id);
        self.highest_epoch = Some(self.highest_epoch.map_or(epoch, |high| high.max(epoch)));
        let mut bytes = Vec::with_capacity(8 + self.packages.len() * PACKAGE_ID_LEN);
        bytes.extend_from_slice(&self.highest_epoch.unwrap_or(0).to_be_bytes());
        for id in &self.packages {
            bytes.extend_from_slice(id);
        }
        write_atomic(path, &bytes)
    }
}
