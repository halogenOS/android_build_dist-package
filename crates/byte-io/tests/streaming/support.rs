// SPDX-License-Identifier: GPL-3.0-or-later

use std::io::{self, Write};
use std::rc::Rc;

use byte_io::{Body, BodyReader, ByteSource, MemorySource, SliceSource, SourceBody, SourceError};

pub const DIGITS: &[u8] = b"0123456789";

pub fn digits_source() -> Rc<dyn ByteSource> {
    Rc::new(MemorySource::new(DIGITS.to_vec()))
}

pub struct BrokenSource;

impl ByteSource for BrokenSource {
    fn len(&self) -> u64 {
        10
    }

    fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> Result<(), SourceError> {
        Err(host_failure())
    }

    fn read_up_to(&self, _offset: u64, _len: u64) -> Result<Vec<u8>, SourceError> {
        Err(host_failure())
    }
}

fn host_failure() -> SourceError {
    SourceError::Host {
        name: "NotReadableError".to_owned(),
        message: "the file changed".to_owned(),
    }
}

pub fn digits_window(start: u64, len: u64) -> SourceBody {
    let window = SliceSource::new(digits_source(), start, len).unwrap();
    SourceBody::new(Rc::new(window))
}

pub struct DeclaredBody {
    pub declared: u64,
    pub bytes: Vec<u8>,
}

impl Body for DeclaredBody {
    fn len(&self) -> u64 {
        self.declared
    }

    fn open(&self) -> Result<Box<dyn BodyReader + '_>, SourceError> {
        Ok(Box::new(self.bytes.as_slice()))
    }
}

#[derive(Default)]
pub struct RecordingSink {
    pub bytes: Vec<u8>,
    pub write_lens: Vec<usize>,
}

impl Write for RecordingSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.bytes.extend_from_slice(buf);
        self.write_lens.push(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub struct FullSink;

impl Write for FullSink {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::ErrorKind::StorageFull.into())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
