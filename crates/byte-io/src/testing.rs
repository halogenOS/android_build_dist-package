// SPDX-License-Identifier: GPL-3.0-only

use std::cell::RefCell;
use std::ops::Range;

use crate::{ByteSource, MemorySource, SourceError, to_len};

pub struct RecordingSource {
    image: MemorySource,
    reads: RefCell<Vec<Range<u64>>>,
}

impl RecordingSource {
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self {
            image: MemorySource::new(bytes),
            reads: RefCell::new(Vec::new()),
        }
    }

    #[must_use]
    pub fn reads(&self) -> Vec<Range<u64>> {
        self.reads.borrow().clone()
    }

    #[must_use]
    pub fn bytes_read(&self) -> u64 {
        self.reads
            .borrow()
            .iter()
            .map(|read| read.end - read.start)
            .sum()
    }

    #[must_use]
    pub fn read_count(&self) -> usize {
        self.reads.borrow().len()
    }

    #[must_use]
    pub fn bytes_read_of(&self, range: &Range<u64>, first: usize) -> u64 {
        let mut parts: Vec<Range<u64>> = self.reads.borrow()[first..]
            .iter()
            .map(|read| read.start.max(range.start)..read.end.min(range.end))
            .filter(|part| part.start < part.end)
            .collect();
        parts.sort_by_key(|part| part.start);
        let mut covered = 0;
        let mut end = range.start;
        for part in parts {
            if part.end > end {
                covered += part.end - part.start.max(end);
                end = part.end;
            }
        }
        covered
    }
}

impl ByteSource for RecordingSource {
    fn len(&self) -> u64 {
        self.image.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), SourceError> {
        self.reads
            .borrow_mut()
            .push(offset..offset + to_len(buf.len()));
        self.image.read_at(offset, buf)
    }

    fn read_up_to(&self, offset: u64, len: u64) -> Result<Vec<u8>, SourceError> {
        self.reads.borrow_mut().push(offset..offset + len);
        self.image.read_up_to(offset, len)
    }
}

pub const FAILURE_NAME: &str = "NotReadableError";
pub const FAILURE_MESSAGE: &str = "the test made this read fail";

pub struct FailingSource {
    image: MemorySource,
    failing: RefCell<Option<Range<u64>>>,
}

impl FailingSource {
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self {
            image: MemorySource::new(bytes),
            failing: RefCell::new(None),
        }
    }

    pub fn fail_reads_of(&self, range: Range<u64>) {
        *self.failing.borrow_mut() = Some(range);
    }

    fn check_failing(&self, offset: u64, len: u64) -> Result<(), SourceError> {
        if let Some(failing) = &*self.failing.borrow()
            && offset < failing.end
            && failing.start < offset + len
        {
            return Err(SourceError::Host {
                name: FAILURE_NAME.to_owned(),
                message: FAILURE_MESSAGE.to_owned(),
            });
        }
        Ok(())
    }
}

impl ByteSource for FailingSource {
    fn len(&self) -> u64 {
        self.image.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), SourceError> {
        self.check_failing(offset, to_len(buf.len()))?;
        self.image.read_at(offset, buf)
    }

    fn read_up_to(&self, offset: u64, len: u64) -> Result<Vec<u8>, SourceError> {
        self.check_failing(offset, len)?;
        self.image.read_up_to(offset, len)
    }
}
