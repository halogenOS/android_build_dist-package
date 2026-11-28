// SPDX-License-Identifier: GPL-3.0-only

use std::num::NonZeroUsize;
use std::ops::Range;
use std::rc::Rc;

use crate::{SourceError, to_len};

/// Bytes of a known length that are read at any offset.
pub trait ByteSource {
    /// The number of bytes of the source.
    fn len(&self) -> u64;

    /// Fills `buf` with the bytes from `offset`.
    ///
    /// # Errors
    ///
    /// Fails when those bytes end past the end of the source or cannot be read.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), SourceError>;

    /// Reads bytes from `offset`, at most `len` of them.
    ///
    /// # Errors
    ///
    /// Fails when the `len` bytes from `offset` end past the end of the source, or when the bytes
    /// cannot be read.
    fn read_up_to(&self, offset: u64, len: u64) -> Result<Vec<u8>, SourceError>;

    /// Reads the `len` bytes from `offset`.
    ///
    /// # Errors
    ///
    /// Fails like [`Self::read_up_to`], and with `SourceError::BodyEndedEarly` when the source
    /// delivers fewer than `len` bytes.
    fn read_exactly(&self, offset: u64, len: u64) -> Result<Vec<u8>, SourceError> {
        let bytes = self.read_up_to(offset, len)?;
        let delivered = to_len(bytes.len());
        if delivered < len {
            return Err(SourceError::BodyEndedEarly {
                declared: len,
                delivered,
            });
        }
        Ok(bytes)
    }

    /// Whether the source is empty.
    #[must_use]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Checks that the `len` bytes from `offset` lie inside the source.
    ///
    /// # Errors
    ///
    /// Returns `SourceError::PastEnd` when they end past `len()` or their end does not fit a `u64`.
    fn ensure_range(&self, offset: u64, len: u64) -> Result<(), SourceError> {
        let size = self.len();
        match offset.checked_add(len) {
            Some(end) if end <= size => Ok(()),
            _ => Err(SourceError::PastEnd { offset, len, size }),
        }
    }
}

/// `len`, or `limit` when `len` is larger.
#[must_use]
pub fn clamp_len(len: u64, limit: usize) -> usize {
    usize::try_from(len).map_or(limit, |len| len.min(limit))
}

/// `offset` as an index into `len` bytes in memory.
///
/// # Errors
///
/// Returns `SourceError::PastEnd` when `offset` lies past the end of those bytes.
pub fn index_within(offset: u64, len: usize) -> Result<usize, SourceError> {
    usize::try_from(offset)
        .ok()
        .filter(|&index| index <= len)
        .ok_or(SourceError::PastEnd {
            offset,
            len: 0,
            size: to_len(len),
        })
}

/// The number of bytes that a body is read in at once.
pub const READ_PIECE_LEN: NonZeroUsize = NonZeroUsize::new(64 * 1024).expect("64 KiB is not zero");

/// A source of bytes in memory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemorySource {
    bytes: Vec<u8>,
}

impl MemorySource {
    /// The source of `bytes`.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    fn bytes_at(&self, offset: u64, len: u64) -> Result<&[u8], SourceError> {
        usize::try_from(offset)
            .ok()
            .zip(usize::try_from(len).ok())
            .and_then(|(start, len)| Some(start..start.checked_add(len)?))
            .and_then(|range| self.bytes.get(range))
            .ok_or_else(|| SourceError::PastEnd {
                offset,
                len,
                size: self.len(),
            })
    }
}

impl ByteSource for MemorySource {
    fn len(&self) -> u64 {
        to_len(self.bytes.len())
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), SourceError> {
        buf.copy_from_slice(self.bytes_at(offset, to_len(buf.len()))?);
        Ok(())
    }

    fn read_up_to(&self, offset: u64, len: u64) -> Result<Vec<u8>, SourceError> {
        Ok(self.bytes_at(offset, len)?.to_vec())
    }
}

/// A range of the bytes of another source, read as a source of its own.
pub struct SliceSource {
    source: Rc<dyn ByteSource>,
    start: u64,
    len: u64,
}

impl SliceSource {
    /// The `len` bytes of `source` from `start`.
    ///
    /// # Errors
    ///
    /// Fails when those bytes end past the end of `source`.
    pub fn new(source: Rc<dyn ByteSource>, start: u64, len: u64) -> Result<Self, SourceError> {
        source.ensure_range(start, len)?;
        Ok(Self { source, start, len })
    }

    /// The range of the other source read by this source.
    #[must_use]
    pub fn range(&self) -> Range<u64> {
        self.start..self.start + self.len
    }
}

impl ByteSource for SliceSource {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), SourceError> {
        self.ensure_range(offset, to_len(buf.len()))?;
        self.source.read_at(self.start + offset, buf)
    }

    fn read_up_to(&self, offset: u64, len: u64) -> Result<Vec<u8>, SourceError> {
        self.ensure_range(offset, len)?;
        self.source.read_up_to(self.start + offset, len)
    }
}
