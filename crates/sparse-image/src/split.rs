// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::mem;
use std::ops::Range;
use std::rc::Rc;

use byte_io::{
    ByteSource, MemorySource, READ_PIECE_LEN, SourceError, clamp_len, index_within, to_len,
    u32_from_u16,
};

use crate::format::{
    CHUNK_HEADER_LEN, ChunkHeader, ChunkType, FILE_HEADER_LEN, FileHeader, SparseLayout,
};
use crate::sparse_file::{SparseChunk, SparseFile};
use crate::write::BLOCK_LEN;

/// The file header of a part and the two chunks that skip the blocks before and after it.
const PART_FRAME_LEN: u32 = u32_from_u16(FILE_HEADER_LEN) + 2 * u32_from_u16(CHUNK_HEADER_LEN);

/// The shortest `max_len` that `ImageBlocks::split` accepts for blocks of `block_len` bytes: the
/// frame of a part and a raw chunk of one block.
#[must_use]
pub fn min_split_len(block_len: u32) -> u64 {
    u64::from(PART_FRAME_LEN) + u64::from(CHUNK_HEADER_LEN) + u64::from(block_len)
}

/// The blocks that an image writes to a partition, in partition order, with the place of their
/// bytes in the image.
pub struct ImageBlocks {
    image: Rc<dyn ByteSource>,
    block_len: u32,
    total_blocks: u32,
    runs: Vec<BlockRun>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum BlockRun {
    /// Blocks that contain the bytes at `data` in the image, then zeros up to the end of the last
    /// block.
    Raw { blocks: u32, data: Range<u64> },
    /// Blocks that repeat the 4 bytes at `value_at` in the image.
    Fill { blocks: u32, value_at: u64 },
    /// Blocks that the image does not write.
    Skip { blocks: u32 },
}

impl ImageBlocks {
    /// The blocks of the sparse image `image`, whose header and chunks are `file`.
    #[must_use]
    pub fn of_sparse(image: Rc<dyn ByteSource>, file: &SparseFile) -> Self {
        Self {
            image,
            block_len: file.header.block_len,
            total_blocks: file.header.total_blocks,
            runs: file.chunks.iter().filter_map(BlockRun::of).collect(),
        }
    }

    /// The blocks of the raw image `image` in blocks of `BLOCK_LEN` bytes, or `None` when it has
    /// more blocks than a sparse image can count.
    #[must_use]
    pub fn of_raw(image: Rc<dyn ByteSource>) -> Option<Self> {
        let len = image.len();
        let total_blocks = u32::try_from(len.div_ceil(u64::from(BLOCK_LEN))).ok()?;
        Some(Self {
            image,
            block_len: BLOCK_LEN,
            total_blocks,
            runs: vec![BlockRun::Raw {
                blocks: total_blocks,
                data: 0..len,
            }],
        })
    }

    /// Splits the blocks into sparse files of at most `max_len` bytes. Each one has the block
    /// count of the whole image, writes some of its blocks and skips the others, and every block
    /// is written by exactly one of them. `None` when `max_len` is shorter than
    /// `min_split_len(block_len)`.
    #[must_use]
    pub fn split(&self, max_len: u32) -> Option<Vec<SparseFilePart>> {
        if u64::from(max_len) < min_split_len(self.block_len) {
            return None;
        }
        let room = max_len - PART_FRAME_LEN;
        let mut parts = Vec::new();
        let mut first_block = 0;
        let mut runs = Vec::new();
        let mut used = 0;
        for run in &self.runs {
            let mut rest = Some(run.clone());
            while let Some(run) = rest.take() {
                let free = room - used;
                if let Some(chunk) = run
                    .header(self.block_len)
                    .filter(|chunk| chunk.total_len <= free)
                {
                    used += chunk.total_len;
                    runs.push(run);
                    continue;
                }
                let (head, tail) = run.split_to_fit(free, self.block_len);
                runs.extend(head);
                let part_runs = mem::take(&mut runs);
                let part_blocks: u32 = part_runs.iter().map(BlockRun::blocks).sum();
                parts.push(self.part(first_block, part_runs)?);
                first_block += part_blocks;
                used = 0;
                rest = match tail {
                    // The chunks that skip the blocks after this part and before the next one
                    // cover these blocks.
                    BlockRun::Skip { blocks } => {
                        first_block += blocks;
                        None
                    }
                    tail @ (BlockRun::Raw { .. } | BlockRun::Fill { .. }) => Some(tail),
                };
            }
        }
        if !runs.is_empty() {
            parts.push(self.part(first_block, runs)?);
        }
        Some(parts)
    }

    fn part(&self, first_block: u32, runs: Vec<BlockRun>) -> Option<SparseFilePart> {
        let blocks: u32 = runs.iter().map(BlockRun::blocks).sum();
        let after = self.total_blocks - first_block - blocks;
        let runs: Vec<BlockRun> = (first_block > 0)
            .then_some(BlockRun::Skip {
                blocks: first_block,
            })
            .into_iter()
            .chain(runs)
            .chain((after > 0).then_some(BlockRun::Skip { blocks: after }))
            .collect();
        let header = FileHeader::new(SparseLayout {
            block_len: self.block_len,
            total_blocks: self.total_blocks,
            total_chunks: u32::try_from(runs.len()).ok()?,
        });
        let mut start = u64::from(FILE_HEADER_LEN);
        let chunks = runs
            .into_iter()
            .map(|run| {
                let chunk = PartChunk {
                    start,
                    header: run.header(self.block_len)?,
                    run,
                };
                start = chunk.end();
                Some(chunk)
            })
            .collect::<Option<_>>()?;
        Some(SparseFilePart {
            image: Rc::clone(&self.image),
            header,
            chunks,
            len: start,
        })
    }
}

impl BlockRun {
    fn of(chunk: &SparseChunk) -> Option<Self> {
        let blocks = chunk.blocks;
        match chunk.kind {
            ChunkType::Raw => Some(Self::Raw {
                blocks,
                data: chunk.data.clone(),
            }),
            ChunkType::Fill => Some(Self::Fill {
                blocks,
                value_at: chunk.data.start,
            }),
            ChunkType::DontCare => Some(Self::Skip { blocks }),
            // A CRC32 chunk contains the checksum of every block before it in the whole image,
            // which does not match a part that writes only some of them.
            ChunkType::Crc32 => None,
        }
    }

    fn kind(&self) -> ChunkType {
        match self {
            Self::Raw { .. } => ChunkType::Raw,
            Self::Fill { .. } => ChunkType::Fill,
            Self::Skip { .. } => ChunkType::DontCare,
        }
    }

    fn blocks(&self) -> u32 {
        match self {
            Self::Raw { blocks, .. } | Self::Fill { blocks, .. } | Self::Skip { blocks } => *blocks,
        }
    }

    fn header(&self, block_len: u32) -> Option<ChunkHeader> {
        ChunkHeader::new(self.kind(), self.blocks(), block_len)
    }

    /// Divides a raw run into the blocks whose chunk fits in `free` bytes and the rest. A fill or
    /// skip run goes to the next part whole.
    fn split_to_fit(self, free: u32, block_len: u32) -> (Option<Self>, Self) {
        let Self::Raw { blocks, data } = self else {
            return (None, self);
        };
        let fitting = free.saturating_sub(u32::from(CHUNK_HEADER_LEN)) / block_len;
        if fitting == 0 {
            return (None, Self::Raw { blocks, data });
        }
        let middle = data.start + u64::from(fitting) * u64::from(block_len);
        (
            Some(Self::Raw {
                blocks: fitting,
                data: data.start..middle,
            }),
            Self::Raw {
                blocks: blocks - fitting,
                data: middle..data.end,
            },
        )
    }
}

/// A sparse file made by `ImageBlocks::split`, which reads the data of its chunks from the image.
pub struct SparseFilePart {
    image: Rc<dyn ByteSource>,
    header: FileHeader,
    chunks: Vec<PartChunk>,
    len: u64,
}

struct PartChunk {
    start: u64,
    header: ChunkHeader,
    run: BlockRun,
}

/// Consecutive bytes of a part that come from one place.
struct PartPiece {
    start: u64,
    len: u64,
    bytes: PieceBytes,
}

enum PieceBytes {
    Header(MemorySource),
    Image { at: u64 },
    Zeros,
}

impl SparseFilePart {
    fn pieces_from(&self, offset: u64) -> impl Iterator<Item = PartPiece> {
        let file_header = PartPiece {
            start: 0,
            len: u64::from(FILE_HEADER_LEN),
            bytes: PieceBytes::Header(MemorySource::new(self.header.to_bytes())),
        };
        let first = self.chunks.partition_point(|chunk| chunk.end() <= offset);
        [file_header]
            .into_iter()
            .chain(
                self.chunks[first..]
                    .iter()
                    .flat_map(|chunk| chunk.pieces(&self.header)),
            )
            .skip_while(move |piece| piece.start + piece.len <= offset)
    }
}

impl PartChunk {
    fn end(&self) -> u64 {
        self.start + u64::from(self.header.total_len)
    }

    fn pieces(&self, file: &FileHeader) -> Vec<PartPiece> {
        let data_at = self.start + u64::from(CHUNK_HEADER_LEN);
        let mut pieces = vec![PartPiece {
            start: self.start,
            len: u64::from(CHUNK_HEADER_LEN),
            bytes: PieceBytes::Header(MemorySource::new(self.header.to_bytes())),
        }];
        match &self.run {
            BlockRun::Raw { blocks, data } => {
                let data_len = data.end - data.start;
                pieces.push(PartPiece {
                    start: data_at,
                    len: data_len,
                    bytes: PieceBytes::Image { at: data.start },
                });
                pieces.push(PartPiece {
                    start: data_at + data_len,
                    len: u64::from(*blocks) * u64::from(file.block_len) - data_len,
                    bytes: PieceBytes::Zeros,
                });
            }
            BlockRun::Fill { value_at, .. } => pieces.push(PartPiece {
                start: data_at,
                len: 4,
                bytes: PieceBytes::Image { at: *value_at },
            }),
            BlockRun::Skip { .. } => {}
        }
        pieces
    }
}

impl PartPiece {
    fn read(&self, image: &dyn ByteSource, offset: u64, buf: &mut [u8]) -> Result<(), SourceError> {
        match &self.bytes {
            PieceBytes::Header(bytes) => bytes.read_at(offset, buf)?,
            PieceBytes::Image { at } => image.read_at(at + offset, buf)?,
            PieceBytes::Zeros => buf.fill(0),
        }
        Ok(())
    }
}

impl ByteSource for SparseFilePart {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), SourceError> {
        self.ensure_range(offset, to_len(buf.len()))?;
        let end = offset + to_len(buf.len());
        let mut rest = buf;
        for piece in self
            .pieces_from(offset)
            .take_while(|piece| piece.start < end)
        {
            let from = offset.max(piece.start);
            let to = end.min(piece.start + piece.len);
            let (part, after) = rest.split_at_mut(index_within(to - from, rest.len())?);
            piece.read(&*self.image, from - piece.start, part)?;
            rest = after;
        }
        Ok(())
    }

    fn read_up_to(&self, offset: u64, len: u64) -> Result<Vec<u8>, SourceError> {
        self.ensure_range(offset, len)?;
        let mut bytes = vec![0; clamp_len(len, READ_PIECE_LEN.get())];
        self.read_at(offset, &mut bytes)?;
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use byte_io::{SourceBody, read_all, usize_from_u32};

    use super::*;
    use crate::{raw_image, read_sparse_file};

    struct HeaderLens {
        file: u16,
        chunk: u16,
    }

    const STANDARD_HEADERS: HeaderLens = HeaderLens {
        file: FILE_HEADER_LEN,
        chunk: CHUNK_HEADER_LEN,
    };

    /// 3 raw blocks, 2 skipped blocks, 4 filled blocks, a CRC32 chunk and 1 raw block.
    const MIXED_CHUNKS: [(ChunkType, u32); 5] = [
        (ChunkType::Raw, 3),
        (ChunkType::DontCare, 2),
        (ChunkType::Fill, 4),
        (ChunkType::Crc32, 0),
        (ChunkType::Raw, 1),
    ];

    fn counted_bytes(len: u64, first_value: u8) -> Vec<u8> {
        (0..=u8::MAX)
            .cycle()
            .skip(usize::from(first_value))
            .take(usize::try_from(len).unwrap())
            .collect()
    }

    fn sparse_image(headers: &HeaderLens, block_len: u32, chunks: &[(ChunkType, u32)]) -> Vec<u8> {
        let file = FileHeader {
            header_len: headers.file,
            chunk_header_len: headers.chunk,
            block_len,
            total_blocks: chunks
                .iter()
                .filter(|(kind, _)| *kind != ChunkType::Crc32)
                .map(|(_, blocks)| blocks)
                .sum(),
            total_chunks: u32::try_from(chunks.len()).unwrap(),
        };
        let mut image = file.to_bytes();
        image.resize(usize::from(headers.file), 0);
        for ((kind, blocks), value) in chunks.iter().zip(1..) {
            let mut chunk = ChunkHeader::new(*kind, *blocks, block_len).unwrap();
            chunk.total_len += u32::from(headers.chunk - CHUNK_HEADER_LEN);
            let mut header = chunk.to_bytes();
            header.resize(usize::from(headers.chunk), 0);
            image.extend(header);
            image.extend(match kind {
                ChunkType::Raw => counted_bytes(kind.data_len(*blocks, block_len), value),
                ChunkType::Fill => vec![value, 0xcd, 0xef, 0x01],
                ChunkType::Crc32 => vec![0; 4],
                ChunkType::DontCare => Vec::new(),
            });
        }
        image
    }

    fn source(bytes: Vec<u8>) -> Rc<dyn ByteSource> {
        Rc::new(MemorySource::new(bytes))
    }

    fn sparse_blocks(image: &[u8]) -> ImageBlocks {
        let image = source(image.to_vec());
        let file = read_sparse_file(&*image).unwrap().unwrap();
        ImageBlocks::of_sparse(image, &file)
    }

    fn expanded(image: Rc<dyn ByteSource>) -> Vec<u8> {
        read_all(&SourceBody::new(raw_image(image).unwrap())).unwrap()
    }

    /// The indexes of the blocks that the raw and fill chunks of a sparse image write.
    fn written_blocks(image: &[u8]) -> Vec<u32> {
        let file = read_sparse_file(&MemorySource::new(image.to_vec()))
            .unwrap()
            .unwrap();
        let mut next = 0;
        let mut written = Vec::new();
        for chunk in file
            .chunks
            .iter()
            .filter(|chunk| chunk.kind != ChunkType::Crc32)
        {
            if chunk.kind != ChunkType::DontCare {
                written.extend(next..next + chunk.blocks);
            }
            next += chunk.blocks;
        }
        written
    }

    /// Splits `blocks` at `max_len`, checks that each part is a sparse file of the whole image
    /// that writes its blocks with the bytes of `expected`, and returns the bytes of the parts.
    fn split_checked(blocks: &ImageBlocks, max_len: u32, expected: &[u8]) -> Vec<Vec<u8>> {
        let block_len = usize_from_u32(blocks.block_len);
        let parts: Vec<Vec<u8>> = blocks
            .split(max_len)
            .unwrap()
            .into_iter()
            .map(|part| read_all(&SourceBody::new(Rc::new(part))).unwrap())
            .collect();
        for part in &parts {
            assert!(to_len(part.len()) <= u64::from(max_len));
            let header = read_sparse_file(&MemorySource::new(part.clone()))
                .unwrap()
                .unwrap()
                .header;
            assert_eq!(header.block_len, blocks.block_len);
            assert_eq!(header.total_blocks, blocks.total_blocks);
            let written = expanded(source(part.clone()));
            for block in written_blocks(part) {
                let start = usize_from_u32(block) * block_len;
                let range = start..start + block_len;
                assert_eq!(written[range.clone()], expected[range]);
            }
        }
        parts
    }

    fn assert_each_block_written_once(parts: &[Vec<u8>], written_by_image: &[u32]) {
        let mut written: Vec<u32> = parts.iter().flat_map(|part| written_blocks(part)).collect();
        written.sort_unstable();
        assert_eq!(written, written_by_image);
    }

    /// Splits the sparse image `image` at `max_len`, checks the parts and returns their count.
    fn split_sparse_checked(image: &[u8], max_len: u32) -> usize {
        let expected = expanded(source(image.to_vec()));
        let parts = split_checked(&sparse_blocks(image), max_len, &expected);
        assert_each_block_written_once(&parts, &written_blocks(image));
        parts.len()
    }

    fn to_max_len(len: u64) -> u32 {
        u32::try_from(len).unwrap()
    }

    #[test]
    fn a_split_sparse_image_writes_each_block_in_exactly_one_part() {
        let image = sparse_image(&STANDARD_HEADERS, BLOCK_LEN, &MIXED_CHUNKS);
        let min_len = min_split_len(BLOCK_LEN);
        assert_eq!(split_sparse_checked(&image, to_max_len(min_len)), 5);
        assert_eq!(
            split_sparse_checked(&image, to_max_len(min_len + u64::from(BLOCK_LEN))),
            3
        );
        assert_eq!(
            split_sparse_checked(&image, to_max_len(to_len(image.len()) - 1)),
            2
        );
    }

    #[test]
    fn a_raw_chunk_after_data_in_a_part_is_divided_at_a_block_boundary() {
        let image = sparse_image(
            &STANDARD_HEADERS,
            BLOCK_LEN,
            &[(ChunkType::Fill, 1), (ChunkType::Raw, 3)],
        );
        let fill_chunk = u64::from(CHUNK_HEADER_LEN) + 4;
        let two_raw_blocks = u64::from(CHUNK_HEADER_LEN) + 2 * u64::from(BLOCK_LEN);
        let max_len = to_max_len(u64::from(PART_FRAME_LEN) + fill_chunk + two_raw_blocks);
        assert_eq!(split_sparse_checked(&image, max_len), 2);
    }

    #[test]
    fn skipped_blocks_at_the_end_of_a_part_start_no_part_of_their_own() {
        let image = sparse_image(
            &STANDARD_HEADERS,
            BLOCK_LEN,
            &[
                (ChunkType::Raw, 1),
                (ChunkType::DontCare, 1),
                (ChunkType::Raw, 1),
                (ChunkType::DontCare, 1),
            ],
        );
        assert_eq!(
            split_sparse_checked(&image, to_max_len(min_split_len(BLOCK_LEN))),
            2
        );
    }

    #[test]
    fn blocks_of_8192_bytes_split_at_their_own_boundaries() {
        let image = sparse_image(&STANDARD_HEADERS, 8192, &MIXED_CHUNKS);
        assert_eq!(
            split_sparse_checked(&image, to_max_len(min_split_len(8192))),
            5
        );
    }

    #[test]
    fn parts_of_an_image_with_longer_headers_have_standard_headers() {
        let headers = HeaderLens {
            file: 32,
            chunk: 16,
        };
        let image = sparse_image(&headers, BLOCK_LEN, &MIXED_CHUNKS);
        assert_eq!(
            split_sparse_checked(&image, to_max_len(min_split_len(BLOCK_LEN))),
            5
        );
    }

    #[test]
    fn a_split_raw_image_ends_its_last_block_with_zeros() {
        let raw = counted_bytes(3 * u64::from(BLOCK_LEN) + 100, 5);
        let blocks = ImageBlocks::of_raw(source(raw.clone())).unwrap();
        let mut expected = raw;
        expected.resize(4 * usize_from_u32(BLOCK_LEN), 0);
        let max_len = to_max_len(min_split_len(BLOCK_LEN) + u64::from(BLOCK_LEN));
        let parts = split_checked(&blocks, max_len, &expected);
        assert_eq!(parts.len(), 2);
        assert_each_block_written_once(&parts, &[0, 1, 2, 3]);
    }

    #[test]
    fn a_maximum_length_without_room_for_one_block_is_refused() {
        let blocks = sparse_blocks(&sparse_image(&STANDARD_HEADERS, BLOCK_LEN, &MIXED_CHUNKS));
        let min_len = to_max_len(min_split_len(BLOCK_LEN));
        assert!(blocks.split(min_len - 1).is_none());
        assert!(blocks.split(min_len).is_some());
    }
}
