// SPDX-License-Identifier: GPL-3.0-only

use std::fmt;

use super::CompressedFile;
use super::index::Extent;
use crate::error::{Corruption, FsReadError, UnsupportedLayout};

const LZ4_MAX_EXPANSION: usize = 255;

/// The algorithm that compresses the physical clusters of an EROFS file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PclusterAlgorithm {
    /// LZ4, the only algorithm that this reader decodes.
    Lz4,
    /// LZMA.
    Lzma,
    /// DEFLATE.
    Deflate,
    /// Zstandard.
    Zstandard,
    /// An algorithm not defined by EROFS.
    Other {
        /// The number of the algorithm.
        id: u8,
    },
}

impl PclusterAlgorithm {
    pub(super) const fn of_id(id: u8) -> Self {
        match id {
            0 => Self::Lz4,
            1 => Self::Lzma,
            2 => Self::Deflate,
            3 => Self::Zstandard,
            other => Self::Other { id: other },
        }
    }
}

impl fmt::Display for PclusterAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Lz4 => f.write_str("LZ4"),
            Self::Lzma => f.write_str("LZMA"),
            Self::Deflate => f.write_str("DEFLATE"),
            Self::Zstandard => f.write_str("Zstandard"),
            Self::Other { id } => write!(f, "the algorithm number {id}"),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Coding {
    Plain,
    Compressed(PclusterAlgorithm),
}

fn does_not_decode(file: &CompressedFile) -> FsReadError {
    file.image.corrupt(Corruption::PclusterDoesNotDecode)
}

pub(super) fn decode(
    file: &CompressedFile,
    extent: &Extent,
    length: usize,
    decoded: &mut Vec<u8>,
) -> Result<(), FsReadError> {
    match extent.coding {
        Coding::Plain => decode_plain(file, extent, length, decoded),
        Coding::Compressed(PclusterAlgorithm::Lz4) => decode_lz4(file, extent, length, decoded),
        Coding::Compressed(algorithm) => Err(file
            .image
            .unsupported(UnsupportedLayout::PclusterAlgorithm { algorithm })),
    }
}

fn read_stored(file: &CompressedFile, extent: &Extent) -> Result<Vec<u8>, FsReadError> {
    let image = &file.image;
    let at = image.locate(0, u64::from(extent.blkaddr), file.block_size)?;
    let len = usize::try_from(extent.blocks)
        .ok()
        .and_then(|blocks| blocks.checked_mul(file.block_size))
        .ok_or_else(|| image.corrupt(Corruption::SizeDoesNotFit))?;
    let stored = image.fetch_up_to(at, len)?;
    if stored.is_empty() {
        return Err(image.corrupt(Corruption::StructureReachesPastEnd));
    }
    Ok(stored)
}

fn decode_plain(
    file: &CompressedFile,
    extent: &Extent,
    length: usize,
    decoded: &mut Vec<u8>,
) -> Result<(), FsReadError> {
    *decoded = Vec::new();
    let mut stored = read_stored(file, extent)?;
    if stored.len() < length {
        return Err(does_not_decode(file));
    }
    stored.truncate(length);
    *decoded = stored;
    Ok(())
}

fn lz4_stream<'a>(file: &CompressedFile, stored: &'a [u8]) -> Result<&'a [u8], FsReadError> {
    if !file.lz4_zero_padding {
        return Ok(stored);
    }
    let start = stored
        .iter()
        .position(|&byte| byte != 0)
        .ok_or_else(|| does_not_decode(file))?;
    Ok(&stored[start..])
}

fn decode_lz4(
    file: &CompressedFile,
    extent: &Extent,
    length: usize,
    decoded: &mut Vec<u8>,
) -> Result<(), FsReadError> {
    let stored = read_stored(file, extent)?;
    let stream = lz4_stream(file, &stored)?;
    if length > stream.len().saturating_mul(LZ4_MAX_EXPANSION) {
        return Err(does_not_decode(file));
    }
    decoded.clear();
    decoded
        .try_reserve_exact(length)
        .map_err(|_refused| file.image.corrupt(Corruption::SizeDoesNotFit))?;
    decoded.resize(length, 0);
    let written = lz4_flex::block::decompress_into(stream, decoded)
        .map_err(|_malformed| does_not_decode(file))?;
    if written == length {
        Ok(())
    } else {
        Err(does_not_decode(file))
    }
}
