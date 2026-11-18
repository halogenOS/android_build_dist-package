// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::fmt::{self, Display, Formatter};

use crate::SparseImageError;

const MAGIC: u32 = 0xed26_ff3a;
pub const FILE_HEADER_LEN: u16 = 28;
pub const CHUNK_HEADER_LEN: u16 = 12;
const MAJOR_VERSION: u16 = 1;
const MINOR_VERSION: u16 = 0;
const UNCHECKED_IMAGE_CHECKSUM: u32 = 0;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChunkType {
    Raw,
    Fill,
    DontCare,
    Crc32,
}

impl Display for ChunkType {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Raw => "raw",
            Self::Fill => "fill",
            Self::DontCare => "don't care",
            Self::Crc32 => "CRC32",
        })
    }
}

impl ChunkType {
    const ALL: [Self; 4] = [Self::Raw, Self::Fill, Self::DontCare, Self::Crc32];

    const fn code(self) -> u16 {
        match self {
            Self::Raw => 0xcac1,
            Self::Fill => 0xcac2,
            Self::DontCare => 0xcac3,
            Self::Crc32 => 0xcac4,
        }
    }

    pub(crate) fn data_len(self, blocks: u32, block_len: u32) -> u64 {
        match self {
            Self::Raw => u64::from(blocks) * u64::from(block_len),
            Self::Fill | Self::Crc32 => 4,
            Self::DontCare => 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SparseLayout {
    pub block_len: u32,
    pub total_blocks: u32,
    pub total_chunks: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileHeader {
    pub(crate) header_len: u16,
    pub(crate) chunk_header_len: u16,
    pub(crate) block_len: u32,
    pub(crate) total_blocks: u32,
    pub(crate) total_chunks: u32,
}

impl FileHeader {
    #[must_use]
    pub fn new(layout: SparseLayout) -> Self {
        Self {
            header_len: FILE_HEADER_LEN,
            chunk_header_len: CHUNK_HEADER_LEN,
            block_len: layout.block_len,
            total_blocks: layout.total_blocks,
            total_chunks: layout.total_chunks,
        }
    }

    /// The block length, block count and chunk count the header declares.
    #[must_use]
    pub fn layout(&self) -> SparseLayout {
        SparseLayout {
            block_len: self.block_len,
            total_blocks: self.total_blocks,
            total_chunks: self.total_chunks,
        }
    }

    /// The length of the file header in bytes, where the first chunk starts.
    #[must_use]
    pub fn header_len(&self) -> u16 {
        self.header_len
    }

    /// The length of each chunk header in bytes, where the data of a chunk starts after it.
    #[must_use]
    pub fn chunk_header_len(&self) -> u16 {
        self.chunk_header_len
    }

    pub(crate) fn has_magic(bytes: &[u8]) -> bool {
        bytes.starts_with(&MAGIC.to_le_bytes())
    }

    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        [
            MAGIC.to_le_bytes().as_slice(),
            &MAJOR_VERSION.to_le_bytes(),
            &MINOR_VERSION.to_le_bytes(),
            &self.header_len.to_le_bytes(),
            &self.chunk_header_len.to_le_bytes(),
            &self.block_len.to_le_bytes(),
            &self.total_blocks.to_le_bytes(),
            &self.total_chunks.to_le_bytes(),
            &UNCHECKED_IMAGE_CHECKSUM.to_le_bytes(),
        ]
        .concat()
    }

    pub(crate) fn parse(bytes: &[u8; FILE_HEADER_LEN as usize]) -> Result<Self, SparseImageError> {
        let header = Self {
            header_len: field16(bytes, 8),
            chunk_header_len: field16(bytes, 10),
            block_len: field32(bytes, 12),
            total_blocks: field32(bytes, 16),
            total_chunks: field32(bytes, 20),
        };
        let major_version = field16(bytes, 4);
        if major_version != MAJOR_VERSION {
            Err(SparseImageError::MajorVersion(major_version))
        } else if header.header_len < FILE_HEADER_LEN || header.chunk_header_len < CHUNK_HEADER_LEN
        {
            Err(SparseImageError::HeaderTooShort {
                file: header.header_len,
                chunk: header.chunk_header_len,
            })
        } else if header.block_len == 0 || !header.block_len.is_multiple_of(4) {
            Err(SparseImageError::BlockLen(header.block_len))
        } else if header.total_blocks == 0 {
            Err(SparseImageError::NoBlocks)
        } else {
            Ok(header)
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChunkHeader {
    pub kind: ChunkType,
    pub blocks: u32,
    pub total_len: u32,
}

impl ChunkHeader {
    #[must_use]
    pub fn new(kind: ChunkType, blocks: u32, file: &FileHeader) -> Option<Self> {
        let total_len = u64::from(file.chunk_header_len) + kind.data_len(blocks, file.block_len);
        Some(Self {
            kind,
            blocks,
            total_len: u32::try_from(total_len).ok()?,
        })
    }

    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        [
            self.kind.code().to_le_bytes().as_slice(),
            &0u16.to_le_bytes(),
            &self.blocks.to_le_bytes(),
            &self.total_len.to_le_bytes(),
        ]
        .concat()
    }

    pub(crate) fn parse(
        bytes: &[u8; CHUNK_HEADER_LEN as usize],
        index: u32,
    ) -> Result<Self, SparseImageError> {
        let code = field16(bytes, 0);
        Ok(Self {
            kind: ChunkType::ALL
                .into_iter()
                .find(|kind| kind.code() == code)
                .ok_or(SparseImageError::UnknownChunk { index, code })?,
            blocks: field32(bytes, 4),
            total_len: field32(bytes, 8),
        })
    }
}

fn field16<const N: usize>(bytes: &[u8; N], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn field32<const N: usize>(bytes: &[u8; N], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}
