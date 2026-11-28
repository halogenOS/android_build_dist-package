// SPDX-License-Identifier: GPL-3.0-only

use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use byte_io::{Body, BodyReader, SourceError, clamp_len, to_len};

const NOTHING_AT_PATH: [io::ErrorKind; 2] = [io::ErrorKind::NotFound, io::ErrorKind::NotADirectory];

/// A regular file read as a body, opened again for each read and closed when the read ends.
pub struct FileBody {
    path: PathBuf,
    len: u64,
}

impl FileBody {
    /// The regular file at `path`, or `None` when `path` is missing or is something else, such as a
    /// directory or a symbolic link.
    ///
    /// # Errors
    ///
    /// Fails when the metadata of `path` cannot be read for another reason than a missing path, or
    /// when the file cannot be opened.
    pub fn find(path: &Path) -> io::Result<Option<Self>> {
        match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.is_file() => Self::from_metadata(path, &metadata).map(Some),
            Ok(_) => Ok(None),
            Err(error) if NOTHING_AT_PATH.contains(&error.kind()) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn from_metadata(path: &Path, metadata: &Metadata) -> io::Result<Self> {
        drop(File::open(path)?);
        Ok(Self {
            path: path.to_owned(),
            len: metadata.len(),
        })
    }
}

impl Body for FileBody {
    fn len(&self) -> u64 {
        self.len
    }

    fn open(&self) -> Result<Box<dyn BodyReader + '_>, SourceError> {
        Ok(Box::new(FileReader {
            file: File::open(&self.path)?,
            remaining: self.len,
        }))
    }
}

struct FileReader {
    file: File,
    remaining: u64,
}

impl BodyReader for FileReader {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, SourceError> {
        let len = clamp_len(self.remaining, buf.len());
        self.file.read_exact(&mut buf[..len])?;
        self.remaining -= to_len(len);
        Ok(len)
    }
}
