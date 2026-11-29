// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::ops::{Range, RangeInclusive};

use byte_io::to_len;

/// Where the image stores the first bytes of a file, the place that a reader of the file fetches
/// first.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct DataStart {
    pub image_offset: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredFile {
    pub size: u64,
    pub runs: Vec<StoredRun>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StoredRun {
    pub file_offset: u64,
    pub len: u64,
    pub image_offset: u64,
    pub coding: RunCoding,
}

impl StoredRun {
    #[must_use]
    pub fn image_range(&self) -> Range<u64> {
        let len = match self.coding {
            RunCoding::Plain => self.len,
            RunCoding::Lz4 { stored_len, .. } => to_len(stored_len),
        };
        self.image_offset..self.image_offset + len
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RunCoding {
    Plain,
    Lz4 {
        stored_len: usize,
        padding: Lz4Padding,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Lz4Padding {
    ZerosBefore,
    ZerosAfter,
}

impl Lz4Padding {
    #[must_use]
    pub fn pad(self, block: Vec<u8>, stored_len: usize) -> Vec<u8> {
        let zeros = vec![0; stored_len - block.len()];
        match self {
            Self::ZerosBefore => [zeros, block].concat(),
            Self::ZerosAfter => [block, zeros].concat(),
        }
    }
}

/// The bytes of the image from the first to the last byte of the inode of a file and of `parts`,
/// the other places that a read of the file reads.
pub(crate) fn span_of(
    inode: Range<u64>,
    parts: impl IntoIterator<Item = Range<u64>>,
) -> RangeInclusive<u64> {
    let (start, end) = parts
        .into_iter()
        .filter(|part| !part.is_empty())
        .fold((inode.start, inode.end), |(start, end), part| {
            (start.min(part.start), end.max(part.end))
        });
    start..=end - 1
}
