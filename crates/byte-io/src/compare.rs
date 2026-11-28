// SPDX-License-Identifier: GPL-3.0-only

use std::num::NonZeroUsize;

use crate::transfer::CheckedReader;
use crate::{Body, Scratch, SourceError, to_len};

/// The two buffers into which [`first_difference`] reads the compared pieces, reused for every
/// comparison.
#[derive(Debug)]
pub struct ComparisonBuffers {
    left: Scratch,
    right: Scratch,
}

impl ComparisonBuffers {
    /// Two buffers of `piece_len` bytes each.
    #[must_use]
    pub fn new(piece_len: NonZeroUsize) -> Self {
        Self {
            left: Scratch::new(piece_len),
            right: Scratch::new(piece_len),
        }
    }
}

/// The offset of the first byte in which `left` and `right` differ, or `None` when both have the
/// same bytes. The end of the shorter body counts as a difference.
///
/// # Errors
///
/// Fails when a body cannot be read or returns another number of bytes than its length.
pub fn first_difference(
    left: &dyn Body,
    right: &dyn Body,
    buffers: &mut ComparisonBuffers,
) -> Result<Option<u64>, SourceError> {
    let left_piece = buffers.left.bytes();
    let right_piece = buffers.right.bytes();
    let mut left_reader = CheckedReader::open(left)?;
    let mut right_reader = CheckedReader::open(right)?;
    let mut offset = 0;
    loop {
        let left_len = left_reader.fill(left_piece)?;
        let right_len = right_reader.fill(right_piece)?;
        let common_len = left_len.min(right_len);
        let in_common = left_piece
            .iter()
            .zip(right_piece.iter())
            .take(common_len)
            .position(|(left_byte, right_byte)| left_byte != right_byte);
        if let Some(at) = in_common.or_else(|| (left_len != right_len).then_some(common_len)) {
            return Ok(Some(offset + to_len(at)));
        }
        if left_len < left_piece.len() {
            return Ok(None);
        }
        offset += to_len(left_len);
    }
}
