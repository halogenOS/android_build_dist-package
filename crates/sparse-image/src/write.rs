// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::io::{self, Write};

use byte_io::{ByteSource, SourceError, to_index, to_len};

use crate::format::{CHUNK_HEADER_LEN, ChunkHeader, ChunkType, FileHeader, SparseLayout};

pub const BLOCK_LEN: u32 = 4096;
const MAX_RAW_BLOCKS: u32 = (u32::MAX - CHUNK_HEADER_LEN as u32) / BLOCK_LEN;

#[derive(Debug)]
pub enum SparseWriteError {
    BlockCount { len: u64 },
    Read(SourceError),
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

#[derive(Clone, Copy)]
struct PlannedChunk {
    kind: ChunkType,
    blocks: u32,
}

pub fn write_sparse_image(
    image: &dyn ByteSource,
    out: &mut dyn Write,
) -> Result<(), SparseWriteError> {
    let block_len = u64::from(BLOCK_LEN);
    let total_blocks = u32::try_from(image.len() / block_len)
        .ok()
        .filter(|&blocks| blocks > 0 && image.len().is_multiple_of(block_len))
        .ok_or(SparseWriteError::BlockCount { len: image.len() })?;
    let mut block = vec![0; to_index(block_len)];
    let chunks = plan_chunks(image, &mut block)?;
    let file = FileHeader::new(SparseLayout {
        block_len: BLOCK_LEN,
        total_blocks,
        total_chunks: u32::try_from(chunks.len()).expect("each chunk has at least one block"),
    });
    out.write_all(&file.to_bytes())
        .map_err(SparseWriteError::Write)?;
    let mut offset = 0;
    for chunk in chunks {
        let header = ChunkHeader::new(chunk.kind, chunk.blocks, &file)
            .expect("a raw chunk has at most MAX_RAW_BLOCKS blocks");
        out.write_all(&header.to_bytes())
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

fn plan_chunks(
    image: &dyn ByteSource,
    block: &mut [u8],
) -> Result<Vec<PlannedChunk>, SparseWriteError> {
    let mut chunks: Vec<PlannedChunk> = Vec::new();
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
        match chunks.last_mut() {
            Some(last)
                if last.kind == kind
                    && (kind == ChunkType::DontCare || last.blocks < MAX_RAW_BLOCKS) =>
            {
                last.blocks += 1;
            }
            _ => chunks.push(PlannedChunk { kind, blocks: 1 }),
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
    use crate::FILE_HEADER_LEN;

    #[test]
    fn a_written_sparse_image_stands_for_the_raw_image_without_its_zero_blocks() {
        let block = usize::try_from(BLOCK_LEN).unwrap();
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
        let image = MemorySource::new(vec![1; usize::try_from(BLOCK_LEN).unwrap() + 1]);
        assert!(matches!(
            write_sparse_image(&image, &mut Vec::new()),
            Err(SparseWriteError::BlockCount { len }) if len == u64::from(BLOCK_LEN) + 1
        ));
    }
}
