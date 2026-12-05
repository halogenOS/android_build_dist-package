// SPDX-License-Identifier: GPL-3.0-only

//! Files read as sources and bodies, and files written under a partial name until they are
//! complete.

#![forbid(unsafe_code)]

mod file_body;
mod partial_file;
mod partial_path;
mod path_source;
mod removal;

pub use file_body::FileBody;
pub use partial_file::{FileAccess, PartialFile, StoredPrefix};
pub use partial_path::partial_path;
pub use path_source::PathSource;
pub use removal::{remove_folder_if_present, remove_if_present};

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::FileExt;
use std::path::Path;

use byte_io::{ByteSource, SourceError, to_len};

/// An open file read at any offset.
#[derive(Debug)]
pub struct FileSource {
    file: File,
    len: u64,
}

impl FileSource {
    /// Opens the file at `path` for reads at any offset.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be opened or its length cannot be measured.
    pub fn open(path: &Path) -> io::Result<Self> {
        Self::from_file(File::open(path)?)
    }

    /// Reads `file` at any offset. Its length is measured by seeking to its end, which gives the
    /// length of a block device too, where the metadata gives 0.
    ///
    /// # Errors
    ///
    /// Fails when `file` cannot seek to its end.
    pub fn from_file(mut file: File) -> io::Result<Self> {
        let len = file.seek(SeekFrom::End(0))?;
        Ok(Self { file, len })
    }
}

impl ByteSource for FileSource {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), SourceError> {
        self.ensure_range(offset, to_len(buf.len()))?;
        Ok(self.file.read_exact_at(buf, offset)?)
    }

    fn read_up_to(&self, offset: u64, len: u64) -> Result<Vec<u8>, SourceError> {
        self.ensure_range(offset, len)?;
        let mut bytes = Vec::new();
        let _delivered: usize = PositionedReader {
            file: &self.file,
            position: offset,
        }
        .take(len)
        .read_to_end(&mut bytes)?;
        Ok(bytes)
    }
}

struct PositionedReader<'file> {
    file: &'file File,
    position: u64,
}

impl Read for PositionedReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let delivered = self.file.read_at(buf, self.position)?;
        self.position += to_len(delivered);
        Ok(delivered)
    }
}
