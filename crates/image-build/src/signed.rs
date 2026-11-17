// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-or-later

use std::rc::Rc;

use byte_io::{Body, BodyReader, SourceError};

pub(crate) struct SignedBody {
    pub(crate) blob: Rc<dyn Body>,
    pub(crate) offset: u64,
    pub(crate) signature: Vec<u8>,
}

impl Body for SignedBody {
    fn len(&self) -> u64 {
        self.offset + self.signature.len() as u64
    }

    fn open(&self) -> Result<Box<dyn BodyReader + '_>, SourceError> {
        Ok(Box::new(SignedReader {
            blob: self.blob.open()?,
            offset: self.offset,
            delivered: 0,
            signature: &self.signature,
        }))
    }
}

struct SignedReader<'a> {
    blob: Box<dyn BodyReader + 'a>,
    offset: u64,
    delivered: u64,
    signature: &'a [u8],
}

impl BodyReader for SignedReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, SourceError> {
        let remaining = self.offset - self.delivered;
        if remaining == 0 {
            return BodyReader::read(&mut self.signature, buf);
        }
        let window = buf
            .len()
            .min(usize::try_from(remaining).unwrap_or(usize::MAX));
        let read = self.blob.read(&mut buf[..window])?;
        if read == 0 && window > 0 {
            return Err(SourceError::BodyEndedEarly {
                declared: self.offset,
                delivered: self.delivered,
            });
        }
        self.delivered += read as u64;
        Ok(read)
    }
}
