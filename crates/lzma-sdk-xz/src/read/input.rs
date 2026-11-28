// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use super::{DecompressError, StreamPart};

/// The longest variable-length integer of the format, in bytes (section 1.2).
const LONGEST_VARINT: u32 = 9;

/// The bytes of a stream with the offset of the next field to read.
pub(super) struct Input<'a> {
    pub(super) bytes: &'a [u8],
    pub(super) at: usize,
}

impl<'a> Input<'a> {
    pub(super) fn rest(&self) -> &'a [u8] {
        &self.bytes[self.at..]
    }

    pub(super) fn peek(&self, part: StreamPart) -> Result<u8, DecompressError> {
        self.rest()
            .first()
            .copied()
            .ok_or(DecompressError::EndsEarly { part })
    }

    pub(super) fn take(
        &mut self,
        len: usize,
        part: StreamPart,
    ) -> Result<&'a [u8], DecompressError> {
        let taken = self
            .rest()
            .get(..len)
            .ok_or(DecompressError::EndsEarly { part })?;
        self.at += len;
        Ok(taken)
    }

    pub(super) fn array<const N: usize>(
        &mut self,
        part: StreamPart,
    ) -> Result<[u8; N], DecompressError> {
        let (taken, _) = self
            .rest()
            .split_first_chunk::<N>()
            .ok_or(DecompressError::EndsEarly { part })?;
        self.at += N;
        Ok(*taken)
    }

    pub(super) fn byte(&mut self, part: StreamPart) -> Result<u8, DecompressError> {
        self.array::<1>(part).map(|[byte]| byte)
    }

    pub(super) fn u32_le(&mut self, part: StreamPart) -> Result<u32, DecompressError> {
        self.array(part).map(u32::from_le_bytes)
    }

    /// Reads a variable-length integer (section 1.2): seven bits per byte, low bits first, in at
    /// most nine bytes, without a null byte after the first.
    pub(super) fn varint(&mut self, part: StreamPart) -> Result<u64, DecompressError> {
        let mut value = 0;
        for index in 0..LONGEST_VARINT {
            let byte = self.byte(part)?;
            if index > 0 && byte == 0 {
                break;
            }
            value |= u64::from(byte & 0x7F) << (7 * index);
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(DecompressError::Invalid { part })
    }

    /// Reads the null bytes that pad the bytes from `start` on to a multiple of four.
    pub(super) fn skip_padding_from(
        &mut self,
        start: usize,
        part: StreamPart,
    ) -> Result<(), DecompressError> {
        let len = self.at - start;
        let padding = self.take(len.next_multiple_of(4) - len, part)?;
        if padding.iter().any(|&byte| byte != 0) {
            return Err(DecompressError::Invalid { part });
        }
        Ok(())
    }
}
