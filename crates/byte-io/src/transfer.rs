// SPDX-License-Identifier: GPL-3.0-only

use std::io::Write;

use crate::{Body, BodyReader, CopyError, Scratch, SourceError, clamp_len, to_len};

struct LengthCheck {
    declared: u64,
    delivered: u64,
}

impl LengthCheck {
    fn new(declared: u64) -> Self {
        Self {
            declared,
            delivered: 0,
        }
    }

    fn remaining(&self) -> u64 {
        self.declared - self.delivered
    }

    fn accept(&mut self, read: usize) -> Result<(), SourceError> {
        let read = to_len(read);
        if read > self.remaining() {
            return Err(SourceError::BodyExceedsLength {
                declared: self.declared,
            });
        }
        self.delivered += read;
        Ok(())
    }

    fn finish(&self) -> Result<u64, SourceError> {
        if self.delivered == self.declared {
            Ok(self.delivered)
        } else {
            Err(SourceError::BodyEndedEarly {
                declared: self.declared,
                delivered: self.delivered,
            })
        }
    }
}

pub(crate) struct CheckedReader<'a> {
    reader: Box<dyn BodyReader + 'a>,
    check: LengthCheck,
}

impl<'a> CheckedReader<'a> {
    pub(crate) fn open(body: &'a dyn Body) -> Result<Self, SourceError> {
        Ok(Self::new(body.open()?, body.len()))
    }

    pub(crate) fn new(reader: Box<dyn BodyReader + 'a>, declared: u64) -> Self {
        Self {
            reader,
            check: LengthCheck::new(declared),
        }
    }

    pub(crate) fn remaining(&self) -> u64 {
        self.check.remaining()
    }

    pub(crate) fn delivered(&self) -> u64 {
        self.check.delivered
    }

    pub(crate) fn read(&mut self, buf: &mut [u8]) -> Result<usize, SourceError> {
        let read = self.reader.read(buf)?;
        if read == 0 {
            let _delivered: u64 = self.check.finish()?;
        } else {
            self.check.accept(read)?;
        }
        Ok(read)
    }

    pub(crate) fn fill(&mut self, buf: &mut [u8]) -> Result<usize, SourceError> {
        let mut filled = 0;
        while filled < buf.len() {
            let read = self.read(&mut buf[filled..])?;
            if read == 0 {
                break;
            }
            filled += read;
        }
        Ok(filled)
    }
}

/// Passes the bytes of `body` to `visit` piece by piece, using `scratch`, and returns the number of
/// bytes passed.
///
/// # Errors
///
/// Fails when `body` cannot be read or returns another number of bytes than its length, or returns
/// the error of `visit`.
pub fn visit_pieces<E: From<SourceError>>(
    body: &dyn Body,
    scratch: &mut Scratch,
    visit: impl FnMut(&[u8]) -> Result<(), E>,
) -> Result<u64, E> {
    BodyPass::open(body)?.visit_next(u64::MAX, scratch, visit)
}

/// Copies the bytes of `body` into `sink` and returns how many it copied.
///
/// # Errors
///
/// Fails when `body` cannot be read or returns another number of bytes than its length, or when
/// `sink` fails. `sink` may then contain part of the body.
pub fn copy_body(
    body: &dyn Body,
    sink: &mut dyn Write,
    scratch: &mut Scratch,
) -> Result<u64, CopyError> {
    visit_pieces(body, scratch, |piece| {
        sink.write_all(piece).map_err(CopyError::Sink)
    })
}

/// One read of a body from start to end in steps chosen by the caller.
pub struct BodyPass<'a> {
    reader: CheckedReader<'a>,
}

impl<'a> BodyPass<'a> {
    /// Starts a pass over the bytes of `body`.
    ///
    /// # Errors
    ///
    /// Fails when `body` cannot be opened.
    pub fn open(body: &'a dyn Body) -> Result<Self, SourceError> {
        Ok(Self {
            reader: CheckedReader::open(body)?,
        })
    }

    /// The offset in the body of the next byte delivered by the pass.
    #[must_use]
    pub fn next_byte(&self) -> u64 {
        self.reader.delivered()
    }

    /// Whether the pass delivered every byte of the body.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.reader.remaining() == 0
    }

    /// Passes the next bytes of the body to `visit`, at most `max` of them, and returns how many it
    /// passed.
    ///
    /// # Errors
    ///
    /// Fails when the body cannot be read or returns another number of bytes than its length, or
    /// returns the error of `visit`.
    pub fn visit_next<E: From<SourceError>>(
        &mut self,
        max: u64,
        scratch: &mut Scratch,
        mut visit: impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<u64, E> {
        let buf = scratch.bytes();
        let mut passed = 0;
        while passed < max && !self.is_finished() {
            let piece = clamp_len(max - passed, buf.len());
            let read = self.reader.read(&mut buf[..piece])?;
            passed += to_len(read);
            visit(&buf[..read])?;
        }
        if self.is_finished() {
            let _at_end: usize = self.reader.read(buf)?;
        }
        Ok(passed)
    }

    /// Copies the next bytes of the body into `sink`, at most `max` of them, and returns how many
    /// it copied.
    ///
    /// # Errors
    ///
    /// Fails when the body cannot be read or returns another number of bytes than its length, or
    /// when `sink` fails. `sink` may then contain part of those bytes.
    pub fn copy_next(
        &mut self,
        max: u64,
        sink: &mut dyn Write,
        scratch: &mut Scratch,
    ) -> Result<u64, CopyError> {
        self.visit_next(max, scratch, |piece| {
            sink.write_all(piece).map_err(CopyError::Sink)
        })
    }
}

/// Reads `reader` to its end, calls `after_piece` after each piece, and returns the number of bytes
/// read.
///
/// # Errors
///
/// Fails when `reader` fails.
pub fn count_delivered<R: BodyReader>(
    reader: &mut R,
    scratch: &mut Scratch,
    mut after_piece: impl FnMut(&R),
) -> Result<u64, SourceError> {
    let buf = scratch.bytes();
    let mut counted = 0;
    loop {
        match reader.read(buf)? {
            0 => return Ok(counted),
            read => {
                counted += to_len(read);
                after_piece(reader);
            }
        }
    }
}

/// The bytes of `body`.
///
/// # Errors
///
/// Fails when `body` cannot be read or returns another number of bytes than its length.
pub fn read_all(body: &dyn Body) -> Result<Vec<u8>, SourceError> {
    let declared = body.len();
    let mut reader = CheckedReader::open(body)?;
    let mut bytes = Vec::new();
    let mut filled = 0;
    loop {
        if filled == bytes.len() {
            let remaining = declared.saturating_sub(to_len(filled));
            bytes.resize(filled + next_room(filled, remaining), 0);
        }
        let read = reader.read(&mut bytes[filled..])?;
        if read == 0 {
            bytes.truncate(filled);
            return Ok(bytes);
        }
        filled += read;
    }
}

fn next_room(filled: usize, remaining: u64) -> usize {
    clamp_len(remaining.saturating_add(1), filled.max(1))
}
