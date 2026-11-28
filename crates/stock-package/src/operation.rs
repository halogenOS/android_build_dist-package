// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::io::{self, Read};
use std::ops::Range;
use std::rc::Rc;

use byte_io::{ByteSource, Digest, SourceError, to_len};
use sha256::Sha256Digest;
use update_metadata::ReplaceKind;

fn decode(kind: ReplaceKind, data: &[u8], limit: u64) -> io::Result<Vec<u8>> {
    let limit = limit.saturating_add(1);
    match kind {
        ReplaceKind::Replace => read_up_to(data, limit),
        ReplaceKind::ReplaceBz => read_up_to(bzip2_rs::DecoderReader::new(data), limit),
        ReplaceKind::ReplaceXz => lzma_sdk_xz::decompress(data, limit)
            .map_err(|source| io::Error::new(io::ErrorKind::InvalidData, source)),
    }
}

fn read_up_to(reader: impl Read, limit: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let _read: usize = reader.take(limit).read_to_end(&mut bytes)?;
    Ok(bytes)
}

pub(crate) struct Operation {
    pub kind: ReplaceKind,
    pub data: Range<u64>,
    pub sha256: Vec<u8>,
    pub filled_len: u64,
    pub block_size: u64,
}

impl Operation {
    /// Decodes `data` into the bytes written by the operation from the start of its blocks. The
    /// rest of its last block is zeros.
    pub fn decode_data(&self, data: &[u8]) -> Result<Vec<u8>, SourceError> {
        let bytes =
            decode(self.kind, data, self.filled_len).map_err(|source| SourceError::Decode {
                range: self.data.clone(),
                source,
            })?;
        let len = to_len(bytes.len());
        if len > self.filled_len {
            return Err(SourceError::BodyExceedsLength {
                declared: self.filled_len,
            });
        }
        if len.next_multiple_of(self.block_size) < self.filled_len {
            return Err(SourceError::BodyEndedEarly {
                declared: self.filled_len,
                delivered: len,
            });
        }
        Ok(bytes)
    }

    pub fn read_data(&self, payload: &Rc<dyn ByteSource>) -> Result<Vec<u8>, SourceError> {
        let data = payload.read_exactly(self.data.start, self.data.end - self.data.start)?;
        let found = Sha256Digest::of(&data);
        if found.as_bytes() != self.sha256.as_slice() {
            return Err(SourceError::Integrity {
                range: self.data.clone(),
                expected: Digest::new(self.sha256.clone()),
                found: Digest::new(found.as_bytes().to_vec()),
            });
        }
        Ok(data)
    }
}
