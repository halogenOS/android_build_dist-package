// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::rc::Rc;

use byte_io::{ByteSource, SourceError, clamp_len, to_len};

use crate::SparseImageError;
use crate::format::{CHUNK_HEADER_LEN, ChunkHeader, ChunkType, FILE_HEADER_LEN, FileHeader};

pub fn raw_image(source: Rc<dyn ByteSource>) -> Result<Rc<dyn ByteSource>, SparseImageError> {
    let start = source
        .read_up_to(0, source.len().min(u64::from(FILE_HEADER_LEN)))
        .map_err(SparseImageError::ReadFileHeader)?;
    if !FileHeader::has_magic(&start) {
        return Ok(source);
    }
    let mut head = [0; FILE_HEADER_LEN as usize];
    source
        .read_at(0, &mut head)
        .map_err(SparseImageError::ReadFileHeader)?;
    let header = FileHeader::parse(&head)?;
    Ok(Rc::new(SparseImage::read(source, &header)?))
}

struct SparseImage {
    source: Rc<dyn ByteSource>,
    chunks: Vec<Chunk>,
    block_len: u64,
    len: u64,
}

struct Chunk {
    start: u64,
    len: u64,
    bytes: ChunkBytes,
}

enum ChunkBytes {
    Raw { at: u64 },
    Fill([u8; 4]),
    DontCare,
}

struct Piece<'a> {
    chunk: &'a Chunk,
    offset: u64,
    len: u64,
}

impl SparseImage {
    fn read(source: Rc<dyn ByteSource>, header: &FileHeader) -> Result<Self, SparseImageError> {
        let block_len = u64::from(header.block_len);
        let mut at = u64::from(header.header_len);
        let mut blocks = 0u64;
        let mut chunks = Vec::new();
        for index in 0..header.total_chunks {
            let indexed = index_chunk(&*source, header, index, at)?;
            at = indexed.end;
            let Some(bytes) = indexed.bytes else {
                continue;
            };
            let start = blocks * block_len;
            blocks += u64::from(indexed.blocks);
            if blocks > u64::from(header.total_blocks) {
                return Err(SparseImageError::BlockCount {
                    declared: header.total_blocks,
                    found: blocks,
                });
            }
            chunks.push(Chunk {
                start,
                len: u64::from(indexed.blocks) * block_len,
                bytes,
            });
        }
        if blocks != u64::from(header.total_blocks) {
            return Err(SparseImageError::BlockCount {
                declared: header.total_blocks,
                found: blocks,
            });
        }
        Ok(Self {
            source,
            chunks,
            block_len,
            len: blocks * block_len,
        })
    }

    fn pieces(&self, offset: u64, len: u64) -> impl Iterator<Item = Piece<'_>> {
        let end = offset + len;
        let first = self
            .chunks
            .partition_point(|chunk| chunk.start + chunk.len <= offset);
        self.chunks[first..]
            .iter()
            .take_while(move |chunk| chunk.start < end)
            .map(move |chunk| {
                let from = offset.max(chunk.start);
                Piece {
                    chunk,
                    offset: from - chunk.start,
                    len: end.min(chunk.start + chunk.len) - from,
                }
            })
    }

    fn read_piece(&self, piece: &Piece<'_>, buf: &mut [u8]) -> Result<(), SourceError> {
        match piece.chunk.bytes {
            ChunkBytes::Raw { at } => self.source.read_at(at + piece.offset, buf)?,
            ChunkBytes::Fill(fill) => {
                let phase = usize::try_from(piece.offset % 4).expect("a remainder of 4 fits");
                for (byte, value) in buf.iter_mut().zip(fill.iter().cycle().skip(phase)) {
                    *byte = *value;
                }
            }
            ChunkBytes::DontCare => buf.fill(0),
        }
        Ok(())
    }
}

impl ByteSource for SparseImage {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), SourceError> {
        self.ensure_range(offset, to_len(buf.len()))?;
        let mut rest = buf;
        for piece in self.pieces(offset, to_len(rest.len())) {
            let (part, after) = rest.split_at_mut(
                usize::try_from(piece.len).expect("a piece is no longer than the buffer"),
            );
            self.read_piece(&piece, part)?;
            rest = after;
        }
        Ok(())
    }

    fn read_up_to(&self, offset: u64, len: u64) -> Result<Vec<u8>, SourceError> {
        self.ensure_range(offset, len)?;
        let Some(piece) = self.pieces(offset, len).next() else {
            return Ok(Vec::new());
        };
        if let ChunkBytes::Raw { at } = piece.chunk.bytes {
            return self.source.read_up_to(at + piece.offset, piece.len);
        }
        let mut bytes = vec![0; clamp_len(piece.len.min(self.block_len), usize::MAX)];
        self.read_piece(&piece, &mut bytes)?;
        Ok(bytes)
    }
}

struct IndexedChunk {
    bytes: Option<ChunkBytes>,
    blocks: u32,
    end: u64,
}

fn index_chunk(
    source: &dyn ByteSource,
    header: &FileHeader,
    index: u32,
    at: u64,
) -> Result<IndexedChunk, SparseImageError> {
    let read = |source| SparseImageError::ReadChunk { index, source };
    let mut head = [0; CHUNK_HEADER_LEN as usize];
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
    let bytes = match chunk.kind {
        ChunkType::Raw => Some(ChunkBytes::Raw { at: data_at }),
        ChunkType::Fill => {
            let mut fill = [0; 4];
            source.read_at(data_at, &mut fill).map_err(read)?;
            Some(ChunkBytes::Fill(fill))
        }
        ChunkType::DontCare => Some(ChunkBytes::DontCare),
        ChunkType::Crc32 => None,
    };
    Ok(IndexedChunk {
        bytes,
        blocks: chunk.blocks,
        end: data_at + data_len,
    })
}
