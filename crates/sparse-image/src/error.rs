// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use byte_io::SourceError;

use crate::ChunkType;

#[derive(Debug)]
pub enum SparseImageError {
    ReadStart(SourceError),
    ReadFileHeader(SourceError),
    ReadChunk {
        index: u32,
        source: SourceError,
    },
    MajorVersion(u16),
    HeaderTooShort {
        file: u16,
        chunk: u16,
    },
    BlockLen(u32),
    NoBlocks,
    UnknownChunk {
        index: u32,
        code: u16,
    },
    ChunkLen {
        index: u32,
        kind: ChunkType,
        total_len: u32,
    },
    BlockCount {
        declared: u32,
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
