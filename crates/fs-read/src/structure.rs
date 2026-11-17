use byte_io::{u16_le, u32_le};

use crate::Format;
use crate::error::{Corruption, FsReadError, UnsupportedLayout};

#[derive(Clone, Copy)]
pub(crate) struct StructureBytes<'a> {
    bytes: &'a [u8],
    format: Format,
}

impl<'a> StructureBytes<'a> {
    pub(crate) const fn new(bytes: &'a [u8], format: Format) -> Self {
        Self { bytes, format }
    }

    pub(crate) const fn len(self) -> usize {
        self.bytes.len()
    }

    pub(crate) const fn corrupt(self, kind: Corruption) -> FsReadError {
        FsReadError::corrupt(self.format, kind)
    }

    pub(crate) const fn unsupported(self, kind: UnsupportedLayout) -> FsReadError {
        FsReadError::unsupported(self.format, kind)
    }

    fn past_the_end(self) -> FsReadError {
        self.corrupt(Corruption::StructureReachesPastEnd)
    }

    pub(crate) fn slice(self, at: usize, len: usize) -> Result<&'a [u8], FsReadError> {
        at.checked_add(len)
            .and_then(|end| self.bytes.get(at..end))
            .ok_or_else(|| self.past_the_end())
    }

    pub(crate) fn within(self, at: usize, len: usize) -> Result<Self, FsReadError> {
        Ok(Self::new(self.slice(at, len)?, self.format))
    }

    pub(crate) fn tail(self, at: usize) -> Result<Self, FsReadError> {
        let bytes = self.bytes.get(at..).ok_or_else(|| self.past_the_end())?;
        Ok(Self::new(bytes, self.format))
    }

    pub(crate) fn u8(self, at: usize) -> Result<u8, FsReadError> {
        self.bytes
            .get(at)
            .copied()
            .ok_or_else(|| self.past_the_end())
    }

    pub(crate) fn u16(self, at: usize) -> Result<u16, FsReadError> {
        u16_le(self.bytes, at).ok_or_else(|| self.past_the_end())
    }

    pub(crate) fn u32(self, at: usize) -> Result<u32, FsReadError> {
        u32_le(self.bytes, at).ok_or_else(|| self.past_the_end())
    }

    pub(crate) fn size(self, value: u64) -> Result<usize, FsReadError> {
        usize::try_from(value).map_err(|_| self.corrupt(Corruption::SizeDoesNotFit))
    }
}

#[derive(Debug)]
pub(crate) struct Structure {
    bytes: Vec<u8>,
    format: Format,
}

impl Structure {
    pub(crate) fn new(bytes: Vec<u8>, format: Format) -> Self {
        Self { bytes, format }
    }

    pub(crate) fn as_view(&self) -> StructureBytes<'_> {
        StructureBytes::new(&self.bytes, self.format)
    }

    pub(crate) fn corrupt(&self, kind: Corruption) -> FsReadError {
        self.as_view().corrupt(kind)
    }

    pub(crate) fn unsupported(&self, kind: UnsupportedLayout) -> FsReadError {
        self.as_view().unsupported(kind)
    }

    pub(crate) fn slice(&self, at: usize, len: usize) -> Result<&[u8], FsReadError> {
        self.as_view().slice(at, len)
    }

    pub(crate) fn u8(&self, at: usize) -> Result<u8, FsReadError> {
        self.as_view().u8(at)
    }

    pub(crate) fn u16(&self, at: usize) -> Result<u16, FsReadError> {
        self.as_view().u16(at)
    }

    pub(crate) fn u32(&self, at: usize) -> Result<u32, FsReadError> {
        self.as_view().u32(at)
    }

    pub(crate) fn size(&self, value: u64) -> Result<usize, FsReadError> {
        self.as_view().size(value)
    }
}
