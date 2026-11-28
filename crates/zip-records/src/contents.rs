// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::fmt;
use std::io::{self, Read};

use flate2::Crc;
use flate2::read::DeflateDecoder;

use crate::read::to_usize;
use crate::{CentralEntry, DEFLATED, STORED};

/// The bytes of a file in a zip archive, by the method with which the archive stores them.
pub enum EntryContents<'a> {
    /// The data of an entry that is stored as it is.
    Stored(&'a [u8]),
    /// The inflated data of a deflated entry.
    Deflated(Vec<u8>),
}

impl EntryContents<'_> {
    /// The bytes of the file.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Stored(bytes) => bytes,
            Self::Deflated(bytes) => bytes,
        }
    }
}

/// Why the file of an entry cannot be read.
#[derive(Debug)]
pub enum EntryContentsError {
    /// The entry is compressed with a method other than stored or deflated.
    Method {
        /// The compression method of the entry.
        method: u16,
    },
    /// The deflated data of the entry cannot be inflated.
    Inflate(io::Error),
    /// The file of the entry differs from the size or the CRC-32 that its central header lists.
    Differs {
        /// The number of bytes of the file, at most one more than the listed size.
        size: usize,
        /// The CRC-32 of the file.
        crc32: u32,
    },
}

impl fmt::Display for EntryContentsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Method { method } => write!(
                f,
                "the entry is compressed with method {method}, which is neither stored nor \
                 deflate"
            ),
            Self::Inflate(_) => f.write_str("the deflated data of the entry cannot be inflated"),
            Self::Differs { size, crc32 } => write!(
                f,
                "the file of the entry has {size} bytes and the CRC-32 {crc32:#010x}, which \
                 differ from its central header"
            ),
        }
    }
}

impl Error for EntryContentsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Method { .. } | Self::Differs { .. } => None,
            Self::Inflate(source) => Some(source),
        }
    }
}

impl<'a> CentralEntry<'a> {
    /// The file of the entry: its data as it is when stored, inflated when deflated.
    ///
    /// # Errors
    ///
    /// Fails when the entry is compressed with another method, when its deflated data cannot be
    /// inflated, or when the file differs from the size or the CRC-32 that the central header
    /// lists.
    pub fn contents(&self) -> Result<EntryContents<'a>, EntryContentsError> {
        let contents = match self.method {
            STORED => EntryContents::Stored(self.data),
            DEFLATED => {
                let mut inflated = Vec::new();
                let _inflated_len = DeflateDecoder::new(self.data)
                    .take(u64::from(self.uncompressed_size) + 1)
                    .read_to_end(&mut inflated)
                    .map_err(EntryContentsError::Inflate)?;
                EntryContents::Deflated(inflated)
            }
            method => return Err(EntryContentsError::Method { method }),
        };
        let file = contents.as_bytes();
        let mut crc = Crc::new();
        crc.update(file);
        if file.len() != to_usize(self.uncompressed_size) || crc.sum() != self.crc32 {
            return Err(EntryContentsError::Differs {
                size: file.len(),
                crc32: crc.sum(),
            });
        }
        Ok(contents)
    }
}
