// SPDX-License-Identifier: GPL-3.0-only

use std::io::{self, Read, Seek, SeekFrom};
use std::rc::Rc;

use crate::{BodyReader, ByteSource, SourceError, clamp_len, to_len};

/// A reader of a source that moves forward from its first byte and can seek to any offset.
pub struct SourceCursor {
    source: Rc<dyn ByteSource>,
    position: u64,
}

impl SourceCursor {
    /// A cursor at the first byte of `source`.
    #[must_use]
    pub fn new(source: Rc<dyn ByteSource>) -> Self {
        Self {
            source,
            position: 0,
        }
    }
}

impl BodyReader for SourceCursor {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, SourceError> {
        let len = clamp_len(self.source.len().saturating_sub(self.position), buf.len());
        if len == 0 {
            return Ok(0);
        }
        self.source.read_at(self.position, &mut buf[..len])?;
        self.position += to_len(len);
        Ok(len)
    }
}

impl Read for SourceCursor {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        Ok(BodyReader::read(self, buf)?)
    }
}

impl Seek for SourceCursor {
    fn seek(&mut self, target: SeekFrom) -> io::Result<u64> {
        let (base, delta) = match target {
            SeekFrom::Start(position) => (position, 0),
            SeekFrom::Current(delta) => (self.position, delta),
            SeekFrom::End(delta) => (self.source.len(), delta),
        };
        self.position = base.checked_add_signed(delta).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek to a position before the start or past u64",
            )
        })?;
        Ok(self.position)
    }
}
