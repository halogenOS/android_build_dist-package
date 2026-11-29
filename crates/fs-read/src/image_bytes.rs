// SPDX-License-Identifier: GPL-3.0-only

use std::cell::RefCell;
use std::rc::Rc;

use byte_io::{ByteSource, clamp_len, to_len};

use crate::Format;
use crate::error::{Corruption, FsReadError, UnsupportedLayout};
use crate::structure::Structure;

#[derive(Clone)]
pub(crate) struct ImageBytes {
    source: Rc<dyn ByteSource>,
    format: Format,
}

impl ImageBytes {
    pub(crate) fn new(source: Rc<dyn ByteSource>, format: Format) -> Self {
        Self { source, format }
    }

    pub(crate) fn corrupt(&self, kind: Corruption) -> FsReadError {
        FsReadError::corrupt(self.format, kind)
    }

    pub(crate) fn unsupported(&self, kind: UnsupportedLayout) -> FsReadError {
        FsReadError::unsupported(self.format, kind)
    }

    fn structure(&self, bytes: Vec<u8>) -> Structure {
        Structure::new(bytes, self.format)
    }

    pub(crate) fn read(&self, at: u64, len: usize) -> Result<Structure, FsReadError> {
        Ok(self.structure(self.fetch(at, len)?))
    }

    fn fetch(&self, at: u64, len: usize) -> Result<Vec<u8>, FsReadError> {
        self.source
            .ensure_range(at, to_len(len))
            .map_err(|_past_the_end| self.corrupt(Corruption::StructureReachesPastEnd))?;
        let mut bytes = vec![0; len];
        self.source.read_at(at, &mut bytes)?;
        Ok(bytes)
    }

    fn available(&self, at: u64, max_len: usize) -> usize {
        clamp_len(self.source.len().saturating_sub(at), max_len)
    }

    pub(crate) fn fetch_up_to(&self, at: u64, max_len: usize) -> Result<Vec<u8>, FsReadError> {
        self.fetch(at, self.available(at, max_len))
    }

    /// Whether the image has the `len` bytes at `at`.
    pub(crate) fn holds(&self, at: u64, len: usize) -> bool {
        at.checked_add(to_len(len))
            .is_some_and(|end| end <= self.source.len())
    }

    pub(crate) fn add(&self, base: u64, offset: u64) -> Result<u64, FsReadError> {
        base.checked_add(offset)
            .ok_or_else(|| self.corrupt(Corruption::OffsetOverflows))
    }

    pub(crate) fn locate(&self, base: u64, index: u64, stride: usize) -> Result<u64, FsReadError> {
        let offset = index
            .checked_mul(to_len(stride))
            .ok_or_else(|| self.corrupt(Corruption::OffsetOverflows))?;
        self.add(base, offset)
    }
}

struct Fetched {
    at: u64,
    bytes: Vec<u8>,
}

impl Fetched {
    fn part(&self, at: u64, len: usize) -> Option<&[u8]> {
        let start = usize::try_from(at.checked_sub(self.at)?).ok()?;
        self.bytes.get(start..start.checked_add(len)?)
    }
}

pub(crate) struct ReadWindow {
    image: ImageBytes,
    len: usize,
    last: RefCell<Option<Fetched>>,
}

impl ReadWindow {
    pub(crate) fn new(image: ImageBytes, len: usize) -> Self {
        Self {
            image,
            len,
            last: RefCell::new(None),
        }
    }

    fn fetch_start(&self, at: u64, len: usize) -> u64 {
        let window = to_len(self.len);
        let skipped = at.checked_rem(window).unwrap_or(0);
        if skipped.saturating_add(to_len(len)) <= window {
            at - skipped
        } else {
            at
        }
    }

    pub(crate) fn read(&self, at: u64, len: usize) -> Result<Structure, FsReadError> {
        let mut last = self.last.borrow_mut();
        if let Some(part) = last.as_ref().and_then(|fetched| fetched.part(at, len)) {
            return Ok(self.image.structure(part.to_vec()));
        }
        let start = self.fetch_start(at, len);
        let fetched = Fetched {
            at: start,
            bytes: self.image.fetch_up_to(start, self.len.max(len))?,
        };
        let part = fetched
            .part(at, len)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| self.image.corrupt(Corruption::StructureReachesPastEnd))?;
        *last = Some(fetched);
        Ok(self.image.structure(part))
    }

    pub(crate) fn read_up_to(&self, at: u64, max_len: usize) -> Result<Structure, FsReadError> {
        self.read(at, self.image.available(at, max_len))
    }
}

#[cfg(test)]
mod tests;
