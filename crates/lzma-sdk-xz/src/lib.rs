// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

//! xz compression of an input into LZMA2 chunks with the dictionary of level 6, and the reading of
//! an xz stream of LZMA2 blocks.

#![forbid(unsafe_code)]

mod container;
mod distance_prices;
mod encoder;
mod length;
mod lzma2;
mod match_finder;
mod model;
mod optimum;
mod price;
mod range_encoder;
mod read;

#[cfg(test)]
mod tests;

use std::error::Error;
use std::fmt;

pub use crate::read::{DecompressError, StreamPart, decompress};

const LEVEL_6_DICT_SIZE: u32 = 1 << 26;
const MIN_REDUCED_DICT_SIZE: u32 = 1 << 12;

/// Why an input cannot be compressed into an xz stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompressError {
    /// The input is longer than the match finder takes at once.
    InputTooLong {
        /// The number of bytes of the input.
        len: usize,
    },
}

impl fmt::Display for CompressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooLong { len } => write!(
                f,
                "the LZMA match finder takes less than 4 GiB at once, not {len} bytes"
            ),
        }
    }
}

impl Error for CompressError {}

/// `input` compressed into an xz stream of LZMA2 chunks.
///
/// # Errors
///
/// Fails when `input` has `u32::MAX` bytes or more.
pub fn compress(input: &[u8]) -> Result<Vec<u8>, CompressError> {
    let len = u32::try_from(input.len())
        .ok()
        .filter(|&len| len < u32::MAX)
        .ok_or(CompressError::InputTooLong { len: input.len() })?;
    if len == 0 {
        return Ok(Vec::new());
    }
    Ok(container::write_stream(input, dict_size(len)))
}

fn dict_size(input_len: u32) -> u32 {
    LEVEL_6_DICT_SIZE.min(input_len.max(MIN_REDUCED_DICT_SIZE))
}
