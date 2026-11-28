// SPDX-License-Identifier: GPL-3.0-only

use std::fmt;
use std::rc::Rc;

use crate::{ByteSource, SourceCursor, SourceError, to_len};

/// Bytes of a known length that are read from the start to the end, as often as needed.
pub trait Body {
    /// The number of bytes of the body.
    fn len(&self) -> u64;

    /// Opens a reader for the bytes of the body, from the start.
    ///
    /// # Errors
    ///
    /// Fails when the bytes of the body cannot be read, for example when its file cannot be
    /// opened.
    fn open(&self) -> Result<Box<dyn BodyReader + '_>, SourceError>;

    /// Whether the body is empty.
    #[must_use]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl fmt::Debug for dyn Body + '_ {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Body").field("len", &self.len()).finish()
    }
}

/// One read of a body from its start.
pub trait BodyReader {
    /// Reads the next bytes into `buf` and returns how many it read, 0 at the end of the body.
    ///
    /// # Errors
    ///
    /// Fails when the next bytes cannot be read.
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, SourceError>;
}

impl BodyReader for &[u8] {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, SourceError> {
        let len = self.len().min(buf.len());
        let (head, rest) = self.split_at(len);
        buf[..len].copy_from_slice(head);
        *self = rest;
        Ok(len)
    }
}

/// A body of bytes in memory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VecBody {
    bytes: Vec<u8>,
}

impl VecBody {
    /// The body of `bytes`.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }
}

impl Body for VecBody {
    fn len(&self) -> u64 {
        to_len(self.bytes.len())
    }

    fn open(&self) -> Result<Box<dyn BodyReader + '_>, SourceError> {
        Ok(Box::new(self.bytes.as_slice()))
    }
}

/// The bytes of a source read as a body, from its first byte to its last.
pub struct SourceBody {
    source: Rc<dyn ByteSource>,
}

impl SourceBody {
    /// The body of all bytes of `source`.
    #[must_use]
    pub fn new(source: Rc<dyn ByteSource>) -> Self {
        Self { source }
    }
}

impl Body for SourceBody {
    fn len(&self) -> u64 {
        self.source.len()
    }

    fn open(&self) -> Result<Box<dyn BodyReader + '_>, SourceError> {
        Ok(Box::new(SourceCursor::new(Rc::clone(&self.source))))
    }
}
