// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use byte_io::SourceError;

use crate::ChunkType;

/// Why a sparse image cannot be read.
#[derive(Debug)]
pub enum SparseImageError {
    /// The start of the image, which tells whether it is sparse, cannot be read.
    ReadStart(SourceError),
    /// The file header cannot be read.
    ReadFileHeader(SourceError),
    /// The header of a chunk cannot be read.
    ReadChunk {
        /// The index of the chunk, from 0.
        index: u32,
        /// The error of the read.
        source: SourceError,
    },
    /// The file header declares a major version other than 1.
    MajorVersion(u16),
    /// The file header declares headers shorter than the format.
    HeaderTooShort {
        /// The length of the file header declared by the file header.
        file: u16,
        /// The length of a chunk header declared by the file header.
        chunk: u16,
    },
    /// The file header declares a block length that is not a positive multiple of 4.
    BlockLen(u32),
    /// The file header declares zero blocks.
    NoBlocks,
    /// A chunk has a type not defined by the format.
    UnknownChunk {
        /// The index of the chunk, from 0.
        index: u32,
        /// The type code of the chunk.
        code: u16,
    },
    /// The total length of a chunk does not fit its type and its blocks.
    ChunkLen {
        /// The index of the chunk, from 0.
        index: u32,
        /// The type of the chunk.
        kind: ChunkType,
        /// The total length that the chunk header declares.
        total_len: u32,
    },
    /// The chunks have another number of blocks than the file header declares.
    BlockCount {
        /// The number of blocks declared by the file header.
        declared: u32,
        /// The number of blocks of the chunks together.
        found: u64,
    },
}

impl Display for SparseImageError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReadStart(source) => write!(f, "the start of the image cannot be read: {source}"),
            Self::ReadFileHeader(source) => {
                write!(f, "the header of the sparse image cannot be read: {source}")
            }
            Self::ReadChunk { index, source } => {
                write!(
                    f,
                    "chunk {index} of the sparse image cannot be read: {source}"
                )
            }
            Self::MajorVersion(version) => {
                write!(
                    f,
                    "the sparse image has the unknown major version {version}"
                )
            }
            Self::HeaderTooShort { file, chunk } => write!(
                f,
                "the sparse image has headers of {file} and {chunk} bytes, shorter than the format allows"
            ),
            Self::BlockLen(len) => write!(
                f,
                "the sparse image has blocks of {len} bytes, which the format does not allow"
            ),
            Self::NoBlocks => write!(f, "the header of the sparse image declares no block"),
            Self::UnknownChunk { index, code } => write!(
                f,
                "chunk {index} of the sparse image has the unknown type {code:#06x}"
            ),
            Self::ChunkLen {
                index,
                kind,
                total_len,
            } => write!(
                f,
                "chunk {index} of the sparse image is {total_len} bytes long, which does not fit a {kind} chunk of its blocks"
            ),
            Self::BlockCount { declared, found } => write!(
                f,
                "the chunks of the sparse image have {found} blocks where its header declares {declared}"
            ),
        }
    }
}

impl Error for SparseImageError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ReadStart(source)
            | Self::ReadFileHeader(source)
            | Self::ReadChunk { source, .. } => Some(source),
            Self::MajorVersion(_)
            | Self::HeaderTooShort { .. }
            | Self::BlockLen(_)
            | Self::NoBlocks
            | Self::UnknownChunk { .. }
            | Self::ChunkLen { .. }
            | Self::BlockCount { .. } => None,
        }
    }
}
