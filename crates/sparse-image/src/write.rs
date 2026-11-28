// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::io::{self, Write};

use byte_io::{ByteSource, SourceError, to_len, usize_from_u32};

use crate::format::{ChunkHeader, ChunkType, FileHeader, SparseLayout};

/// The number of bytes of a block of the sparse images written by this crate.
pub const BLOCK_LEN: u32 = 4096;

/// Why a raw image cannot be written as a sparse image.
#[derive(Debug)]
pub enum SparseWriteError {
    /// The raw image is not between 1 and `u32::MAX` whole blocks long.
    BlockCount {
        /// The number of bytes of the raw image.
        len: u64,
    },
    /// The raw image cannot be read.
    Read(SourceError),
    /// The sparse image cannot be written.
    Write(io::Error),
}

impl Display for SparseWriteError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::BlockCount { len } => write!(
                f,
                "an image of {len} bytes is not between 1 and 2^32 - 1 whole blocks of {BLOCK_LEN} \
                 bytes"
            ),
            Self::Read(source) => write!(f, "the raw image cannot be read: {source}"),
            Self::Write(source) => write!(f, "the sparse image cannot be stored: {source}"),
        }
    }
}

impl Error for SparseWriteError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::BlockCount { .. } => None,
            Self::Read(source) => Some(source),
            Self::Write(source) => Some(source),
        }
    }
}

/// Writes `image` to `out` as a sparse image of blocks of `BLOCK_LEN` bytes, with a don't-care
/// chunk for each run of zero blocks.
///
/// # Errors
///
/// Fails when `image` is not between 1 and `u32::MAX` whole blocks long, when it cannot be read, or
/// when `out` fails. `out` may then contain part of the sparse image.
pub fn write_sparse_image(
    image: &dyn ByteSource,
    out: &mut dyn Write,
) -> Result<(), SparseWriteError> {
    let block_len = u64::from(BLOCK_LEN);
    let total_blocks = u32::try_from(image.len() / block_len)
        .ok()
        .filter(|&blocks| blocks > 0 && image.len().is_multiple_of(block_len))
        .ok_or(SparseWriteError::BlockCount { len: image.len() })?;
    let mut block = vec![0; usize_from_u32(BLOCK_LEN)];
    let chunks = plan_chunks(image, &mut block)?;
    let file = FileHeader::new(SparseLayout {
        block_len: BLOCK_LEN,
        total_blocks,
        // Each chunk has at least one block, so more chunks than a u32 counts means more blocks.
        total_chunks: u32::try_from(chunks.len())
            .map_err(|_| SparseWriteError::BlockCount { len: image.len() })?,
    });
    out.write_all(&file.to_bytes())
        .map_err(SparseWriteError::Write)?;
    let mut offset = 0;
    for chunk in chunks {
        out.write_all(&chunk.to_bytes())
            .map_err(SparseWriteError::Write)?;
        let end = offset + u64::from(chunk.blocks) * block_len;
        while chunk.kind == ChunkType::Raw && offset < end {
            image
                .read_at(offset, &mut block)
                .map_err(SparseWriteError::Read)?;
            out.write_all(&block).map_err(SparseWriteError::Write)?;
            offset += block_len;
        }
        offset = end;
    }
    Ok(())
}

/// The chunks of `image`: a don't-care chunk for each run of zero blocks, and raw chunks for the
/// other runs, each as long as its total length in a u32 allows.
fn plan_chunks(
    image: &dyn ByteSource,
    block: &mut [u8],
) -> Result<Vec<ChunkHeader>, SparseWriteError> {
    let mut chunks: Vec<ChunkHeader> = Vec::new();
    let mut offset = 0;
    while offset < image.len() {
        image
            .read_at(offset, block)
            .map_err(SparseWriteError::Read)?;
        let kind = if block.iter().all(|&byte| byte == 0) {
            ChunkType::DontCare
        } else {
            ChunkType::Raw
        };
        if let Some(last) = chunks.last_mut()
            && last.kind == kind
            && let Some(grown) = last
                .blocks
                .checked_add(1)
                .and_then(|blocks| ChunkHeader::new(kind, blocks, BLOCK_LEN))
        {
            *last = grown;
        } else {
            // Only a block longer than u32::MAX - 12 bytes does not fit a chunk of its own.
            chunks.push(
                ChunkHeader::new(kind, 1, BLOCK_LEN)
                    .ok_or(SparseWriteError::BlockCount { len: image.len() })?,
            );
        }
        offset += to_len(block.len());
    }
    Ok(chunks)
}

#[cfg(test)]
mod tests {
    use std::rc::Rc;

    use byte_io::{MemorySource, SourceBody, read_all};

    use super::*;
    use crate::format::{CHUNK_HEADER_LEN, FILE_HEADER_LEN};

    #[test]
    fn a_written_sparse_image_stands_for_the_raw_image_without_its_zero_blocks() {
        let block = usize_from_u32(BLOCK_LEN);
        let mut raw = vec![0; 6 * block];
        raw[block + 7] = 1;
        raw[2 * block..3 * block].fill(0xa5);
        raw[5 * block] = 2;
        let mut sparse = Vec::new();
        write_sparse_image(&MemorySource::new(raw.clone()), &mut sparse).unwrap();

        let headers = usize::from(FILE_HEADER_LEN) + 4 * usize::from(CHUNK_HEADER_LEN);
        assert_eq!(sparse.len(), headers + 3 * block);
        let read = crate::raw_image(Rc::new(MemorySource::new(sparse))).unwrap();
        assert_eq!(read_all(&SourceBody::new(read)).unwrap(), raw);
    }

    #[test]
    fn an_image_of_part_of_a_block_is_refused() {
        let image = MemorySource::new(vec![1; usize_from_u32(BLOCK_LEN) + 1]);
        assert!(matches!(
            write_sparse_image(&image, &mut Vec::new()),
            Err(SparseWriteError::BlockCount { len }) if len == u64::from(BLOCK_LEN) + 1
        ));
    }
}
