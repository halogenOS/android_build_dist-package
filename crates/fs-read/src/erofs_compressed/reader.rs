// SPDX-License-Identifier: GPL-3.0-only

use byte_io::{BodyReader, SourceError, clamp_len, to_len};

use super::CompressedFile;
use super::decode::decode;
use super::index::Extents;
use crate::error::{Corruption, FsReadError};

pub(crate) struct CompressedReader {
    file: CompressedFile,
    size: u64,
    extents: Extents,
    decoded: Vec<u8>,
    taken: usize,
    position: u64,
    failed: bool,
}

impl CompressedReader {
    pub(crate) fn open(file: CompressedFile, size: u64) -> Result<Self, FsReadError> {
        let extents = Extents::open(&file, size)?;
        Ok(Self {
            file,
            size,
            extents,
            decoded: Vec::new(),
            taken: 0,
            position: 0,
            failed: false,
        })
    }

    fn decode_next(&mut self) -> Result<bool, FsReadError> {
        while let Some((extent, length)) = self.extents.next_with_len()? {
            if length > 0 {
                let length = usize::try_from(length)
                    .map_err(|_too_big| self.file.image.corrupt(Corruption::SizeDoesNotFit))?;
                decode(&self.file, &extent, length, &mut self.decoded)?;
                self.taken = 0;
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn read_some(&mut self, buf: &mut [u8]) -> Result<usize, FsReadError> {
        if self.position >= self.size || buf.is_empty() {
            return Ok(0);
        }
        if self.taken == self.decoded.len() && !self.decode_next()? {
            return Err(self
                .file
                .image
                .corrupt(Corruption::PclustersEndBeforeFileSize));
        }
        let available = &self.decoded[self.taken..];
        let count = clamp_len(self.size - self.position, available.len().min(buf.len()));
        buf[..count].copy_from_slice(&available[..count]);
        self.taken += count;
        self.position += to_len(count);
        Ok(count)
    }
}

impl BodyReader for CompressedReader {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, SourceError> {
        let read = if self.failed {
            Err(self.file.image.corrupt(Corruption::ReadAfterFailure))
        } else {
            self.read_some(buf)
        };
        self.failed |= read.is_err();
        Ok(read?)
    }
}
