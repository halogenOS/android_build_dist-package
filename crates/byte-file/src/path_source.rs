// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use byte_io::{ByteSource, SourceError, to_len};

use crate::FileSource;

/// A file read at any offset, opened again for each read, so that no file is open between reads.
pub struct PathSource {
    path: PathBuf,
    len: u64,
}

impl PathSource {
    /// A source that opens the file at `path` again for each read.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be opened or its metadata cannot be read.
    pub fn open(path: &Path) -> io::Result<Self> {
        let len = File::open(path)?.metadata()?.len();
        Ok(Self {
            path: path.to_owned(),
            len,
        })
    }
}

impl ByteSource for PathSource {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), SourceError> {
        self.ensure_range(offset, to_len(buf.len()))?;
        FileSource::open(&self.path)?.read_at(offset, buf)
    }

    fn read_up_to(&self, offset: u64, len: u64) -> Result<Vec<u8>, SourceError> {
        self.ensure_range(offset, len)?;
        FileSource::open(&self.path)?.read_up_to(offset, len)
    }
}
