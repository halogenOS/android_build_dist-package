// SPDX-License-Identifier: GPL-3.0-or-later

use std::rc::Rc;

use crate::{Body, BodyReader, SourceError};

pub trait RunningChecksum: Clone {
    type Value: PartialEq;

    fn update(&mut self, piece: &[u8]);

    fn finish(self) -> Self::Value;
}

pub struct CheckedBody<C: RunningChecksum> {
    body: Rc<dyn Body>,
    start: C,
    expected: C::Value,
}

impl<C: RunningChecksum> CheckedBody<C> {
    #[must_use]
    pub fn new(body: Rc<dyn Body>, checksum: C, prefix: &[u8], expected: C::Value) -> Self {
        let mut start = checksum;
        start.update(prefix);
        Self {
            body,
            start,
            expected,
        }
    }
}

impl<C: RunningChecksum> Body for CheckedBody<C> {
    fn len(&self) -> u64 {
        self.body.len()
    }

    fn open(&self) -> Result<Box<dyn BodyReader + '_>, SourceError> {
        Ok(Box::new(CheckedReader {
            reader: self.body.open()?,
            running: Some(self.start.clone()),
            expected: &self.expected,
        }))
    }
}

struct CheckedReader<'a, C: RunningChecksum> {
    reader: Box<dyn BodyReader + 'a>,
    running: Option<C>,
    expected: &'a C::Value,
}

impl<C: RunningChecksum> BodyReader for CheckedReader<'_, C> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, SourceError> {
        let read = self.reader.read(buf)?;
        if read == 0 && !buf.is_empty() {
            if let Some(running) = self.running.take()
                && running.finish() != *self.expected
            {
                return Err(SourceError::BodyChanged);
            }
        } else if let Some(running) = &mut self.running {
            running.update(&buf[..read]);
        }
        Ok(read)
    }
}
