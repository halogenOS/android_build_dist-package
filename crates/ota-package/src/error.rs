// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::fmt;

use byte_io::SourceError;
use lzma_sdk_xz::CompressError;
use release::{ChunkOperation, PartitionName};
use sha256::Sha256Digest;

#[derive(Debug)]
pub enum PackageError {
    NotWholeBlocks {
        partition: PartitionName,
        size: u64,
    },
    Read {
        partition: PartitionName,
        source: SourceError,
    },
    SizeDiffers {
        partition: PartitionName,
        listed: u64,
        found: u64,
    },
    OperationCount {
        partition: PartitionName,
        listed: usize,
        chunks: usize,
    },
    OperationData(Box<OperationDataDifference>),
    Compress {
        partition: PartitionName,
        index: usize,
        source: CompressError,
    },
    SignatureLenTooLarge {
        len: usize,
    },
    SignatureLength {
        expected: u32,
        found: usize,
    },
    SignatureTooLong {
        len: usize,
    },
    EndRecordInComment,
    ApexInfo(prost::DecodeError),
    PropertyFilesTooLong {
        key: &'static str,
        len: usize,
        reserved: usize,
    },
}

#[derive(Debug)]
pub struct OperationDataDifference {
    pub partition: PartitionName,
    pub index: usize,
    pub listed: ChunkOperation,
    pub found_size: u64,
    pub found_sha256: Sha256Digest,
}

impl fmt::Display for OperationDataDifference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            partition,
            index,
            listed,
            found_size,
            found_sha256,
        } = self;
        write!(
            f,
            "the data made for chunk {index} of the image of {partition} has {found_size} bytes \
             with the SHA-256 {found_sha256}, and the release lists {} bytes with the SHA-256 {}",
            listed.size, listed.sha256
        )
    }
}

impl fmt::Display for PackageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotWholeBlocks { partition, size } => write!(
                f,
                "the image of {partition} has {size} bytes, which is not a whole number of blocks \
                 of 4096 bytes"
            ),
            Self::Read { partition, source } => {
                write!(f, "the image of {partition} cannot be read: {source}")
            }
            Self::SizeDiffers {
                partition,
                listed,
                found,
            } => write!(
                f,
                "the bytes handed in for the image of {partition} are {found} long, and the payload \
                 lists {listed}"
            ),
            Self::OperationCount {
                partition,
                listed,
                chunks,
            } => write!(
                f,
                "the release lists {listed} payload operations for the image of {partition}, \
                 which has {chunks} chunks"
            ),
            Self::OperationData(difference) => difference.fmt(f),
            Self::Compress {
                partition,
                index,
                source,
            } => write!(
                f,
                "chunk {index} of the image of {partition} cannot be compressed: {source}"
            ),
            Self::SignatureLenTooLarge { len } => write!(
                f,
                "a payload signature of {len} bytes does not fit the 32 bits of its length"
            ),
            Self::SignatureLength { expected, found } => write!(
                f,
                "a payload signature has {found} bytes, and the payload is made for signatures of \
                 {expected}"
            ),
            Self::SignatureTooLong { len } => write!(
                f,
                "the whole-file signature has {len} bytes, more than the zip comment takes"
            ),
            Self::EndRecordInComment => f.write_str(
                "the whole-file signature contains the bytes that mark the end of a zip file",
            ),
            Self::ApexInfo(source) => {
                write!(f, "apex_info.pb is not a list of APEX packages: {source}")
            }
            Self::PropertyFilesTooLong { key, len, reserved } => write!(
                f,
                "the metadata value {key} has {len} characters, more than the {reserved} that the \
                 build reserves for it before signing"
            ),
        }
    }
}

impl Error for PackageError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Read { source, .. } => Some(source),
            Self::ApexInfo(source) => Some(source),
            Self::Compress { source, .. } => Some(source),
            Self::NotWholeBlocks { .. }
            | Self::SizeDiffers { .. }
            | Self::OperationCount { .. }
            | Self::OperationData(_)
            | Self::SignatureLenTooLarge { .. }
            | Self::SignatureLength { .. }
            | Self::SignatureTooLong { .. }
            | Self::EndRecordInComment
            | Self::PropertyFilesTooLong { .. } => None,
        }
    }
}
