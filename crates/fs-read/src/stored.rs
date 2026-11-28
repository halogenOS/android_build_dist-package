// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::ops::{Range, RangeInclusive};

use byte_io::to_len;

/// Where the image stores the first bytes of a file, the place that a reader of the file fetches
/// first.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct DataStart {
    /// The offset in the image.
    pub image_offset: u64,
}

/// Where a partition image stores the bytes of a regular file: one run for each part of the file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredFile {
    /// The number of bytes of the file.
    pub size: u64,
    /// The runs of the file, in the order of the file. A part of the file without a run is a hole
    /// of zeros.
    pub runs: Vec<StoredRun>,
}

/// A part of a file stored in one place of the image, as it is or as one LZ4 block.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StoredRun {
    /// The offset of the part in the file.
    pub file_offset: u64,
    /// The number of bytes of the part in the file.
    pub len: u64,
    /// The offset in the image at which the part is stored.
    pub image_offset: u64,
    /// How the part is stored.
    pub coding: RunCoding,
}

impl StoredRun {
    /// The bytes of the image that store the part.
    #[must_use]
    pub fn image_range(&self) -> Range<u64> {
        let len = match self.coding {
            RunCoding::Plain => self.len,
            RunCoding::Lz4 { stored_len, .. } => to_len(stored_len),
        };
        self.image_offset..self.image_offset + len
    }
}

/// How a part of a file is stored in the image.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RunCoding {
    /// The bytes of the part, as they are.
    Plain,
    /// One LZ4 block that decodes to the bytes of the part, padded with zeros.
    Lz4 {
        /// The number of bytes of the block in the image, its padding included.
        stored_len: usize,
        /// On which side of the block the zeros lie.
        padding: Lz4Padding,
    },
}

/// On which side of an LZ4 block an EROFS image stores its padding zeros.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Lz4Padding {
    /// The zeros come before the block, as images with the `LZ4_0PADDING` feature store them.
    ZerosBefore,
    /// The zeros come after the block.
    ZerosAfter,
}

impl Lz4Padding {
    /// `block` padded with zeros on this side to `stored_len` bytes.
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
