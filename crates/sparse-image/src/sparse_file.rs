// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::ops::Range;

use byte_io::{ByteSource, usize_from_u16};

use crate::SparseImageError;
use crate::format::{CHUNK_HEADER_LEN, ChunkHeader, ChunkType, FILE_HEADER_LEN, FileHeader};

/// The checked file header of a sparse image and its chunks in file order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SparseFile {
    /// The file header.
    pub header: FileHeader,
    /// The chunks, in the order of the file.
    pub chunks: Vec<SparseChunk>,
}

impl SparseFile {
    /// The bytes that the blocks of the image take: the block length times the block count of
    /// its header.
    #[must_use]
    pub fn contents_len(&self) -> u64 {
        u64::from(self.header.block_len) * u64::from(self.header.total_blocks)
    }
}

/// One chunk of a sparse image, with the places of its header and its data in the file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SparseChunk {
    /// The type of the chunk.
    pub kind: ChunkType,
    /// The number of blocks of the raw image represented by the chunk.
    pub blocks: u32,
    /// The bytes of the chunk header in the file.
    pub header: Range<u64>,
    /// The bytes of the data of the chunk in the file.
    pub data: Range<u64>,
}

/// Reads the file header and the chunks of the sparse image in `source`, or `None` when `source`
/// does not start with the sparse magic.
///
/// # Errors
///
/// Fails for a sparse image whose version, header lengths or block length the format does not
/// allow, whose chunk lengths do not match their kind, whose chunks end past the end of `source`,
/// or whose chunks do not add up to the block count in its header.
pub fn read_sparse_file(source: &dyn ByteSource) -> Result<Option<SparseFile>, SparseImageError> {
    let start = source
        .read_up_to(0, source.len().min(u64::from(FILE_HEADER_LEN)))
        .map_err(SparseImageError::ReadStart)?;
    if !FileHeader::has_magic(&start) {
        return Ok(None);
    }
    let mut head = [0; usize_from_u16(FILE_HEADER_LEN)];
    source
        .read_at(0, &mut head)
        .map_err(SparseImageError::ReadFileHeader)?;
    let header = FileHeader::parse(&head)?;
    let mut at = u64::from(header.header_len);
    let mut chunks = Vec::new();
    for index in 0..header.total_chunks {
        let chunk = read_chunk(source, &header, index, at)?;
        at = chunk.data.end;
        chunks.push(chunk);
    }
    // A CRC32 chunk contains a checksum of the blocks before it and adds no blocks to the image.
    let found = chunks
        .iter()
        .filter(|chunk| chunk.kind != ChunkType::Crc32)
        .map(|chunk| u64::from(chunk.blocks))
        .sum();
    if found != u64::from(header.total_blocks) {
        return Err(SparseImageError::BlockCount {
            declared: header.total_blocks,
            found,
        });
    }
    Ok(Some(SparseFile { header, chunks }))
}

fn read_chunk(
    source: &dyn ByteSource,
    header: &FileHeader,
    index: u32,
    at: u64,
) -> Result<SparseChunk, SparseImageError> {
    let read = |source| SparseImageError::ReadChunk { index, source };
    let mut head = [0; usize_from_u16(CHUNK_HEADER_LEN)];
    source.read_at(at, &mut head).map_err(read)?;
    let chunk = ChunkHeader::parse(&head, index)?;
    let data_at = at + u64::from(header.chunk_header_len);
    let data_len = chunk.kind.data_len(chunk.blocks, header.block_len);
    if u64::from(chunk.total_len) != u64::from(header.chunk_header_len) + data_len {
        return Err(SparseImageError::ChunkLen {
            index,
            kind: chunk.kind,
            total_len: chunk.total_len,
        });
    }
    source.ensure_range(data_at, data_len).map_err(read)?;
    Ok(SparseChunk {
        kind: chunk.kind,
        blocks: chunk.blocks,
        header: at..data_at,
        data: data_at..data_at + data_len,
    })
}
