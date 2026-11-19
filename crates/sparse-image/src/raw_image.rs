// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::rc::Rc;

use byte_io::{ByteSource, SourceError, clamp_len, index_within, to_len};

use crate::SparseImageError;
use crate::format::ChunkType;
use crate::sparse_file::{SparseFile, read_sparse_file};

/// The raw image of `source`: the blocks of a sparse image written out, or `source` itself when it
/// is not sparse.
///
/// # Errors
///
/// Fails when `source` starts with the sparse magic but is not a sparse image that
/// `read_sparse_file` can read.
pub fn raw_image(source: Rc<dyn ByteSource>) -> Result<Rc<dyn ByteSource>, SparseImageError> {
    match read_sparse_file(&*source)? {
        Some(sparse) => Ok(Rc::new(SparseImage::read(source, &sparse)?)),
        None => Ok(source),
    }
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
    fn read(source: Rc<dyn ByteSource>, sparse: &SparseFile) -> Result<Self, SparseImageError> {
        let block_len = u64::from(sparse.header.block_len);
        let mut start = 0;
        let mut chunks = Vec::new();
        for (index, chunk) in (0..).zip(&sparse.chunks) {
            let bytes = match chunk.kind {
                ChunkType::Raw => ChunkBytes::Raw {
                    at: chunk.data.start,
                },
                ChunkType::Fill => {
                    let mut fill = [0; 4];
                    source
                        .read_at(chunk.data.start, &mut fill)
                        .map_err(|source| SparseImageError::ReadChunk { index, source })?;
                    ChunkBytes::Fill(fill)
                }
                ChunkType::DontCare => ChunkBytes::DontCare,
                ChunkType::Crc32 => continue,
            };
            let chunk_len = u64::from(chunk.blocks) * block_len;
            chunks.push(Chunk {
                start,
                len: chunk_len,
                bytes,
            });
            start += chunk_len;
        }
        Ok(Self {
            source,
            chunks,
            block_len,
            len: sparse.contents_len(),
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
                let phase = index_within(piece.offset % 4, fill.len())?;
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
            let (part, after) = rest.split_at_mut(index_within(piece.len, rest.len())?);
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
