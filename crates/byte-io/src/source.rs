// SPDX-License-Identifier: GPL-3.0-only

use std::num::NonZeroUsize;
use std::ops::Range;
use std::rc::Rc;

use crate::SourceError;

pub trait ByteSource {
    fn len(&self) -> u64;

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), SourceError>;

    fn read_up_to(&self, offset: u64, len: u64) -> Result<Vec<u8>, SourceError>;

    #[must_use]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn ensure_range(&self, offset: u64, len: u64) -> Result<(), SourceError> {
        let size = self.len();
        match offset.checked_add(len) {
            Some(end) if end <= size => Ok(()),
            _ => Err(SourceError::PastEnd { offset, len, size }),
        }
    }
}

#[must_use]
pub fn clamp_len(len: u64, limit: usize) -> usize {
    usize::try_from(len).map_or(limit, |len| len.min(limit))
}

#[must_use]
pub fn to_index(offset: u64) -> usize {
    usize::try_from(offset).expect("an offset into bytes in memory fits in usize")
}

/// The length or count of bytes held in memory, as the `u64` that a `ByteSource` uses for sizes.
#[must_use]
pub fn to_len(len: usize) -> u64 {
    u64::try_from(len).expect("a length of bytes in memory fits in u64")
}

pub const READ_PIECE_LEN: NonZeroUsize = NonZeroUsize::new(64 * 1024).expect("64 KiB is not zero");

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemorySource {
    bytes: Vec<u8>,
}

impl MemorySource {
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

pub struct SliceSource {
    source: Rc<dyn ByteSource>,
    start: u64,
    len: u64,
}

impl SliceSource {
    pub fn new(source: Rc<dyn ByteSource>, start: u64, len: u64) -> Result<Self, SourceError> {
        source.ensure_range(start, len)?;
        Ok(Self { source, start, len })
    }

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
