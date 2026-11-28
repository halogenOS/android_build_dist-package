// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::fmt;

use byte_io::SourceError;
use lzma_sdk_xz::CompressError;
use release::{ChunkOperation, PartitionName};
use sha256::Sha256Digest;

/// Why an OTA package or its payload cannot be written.
#[derive(Debug)]
pub enum PackageError {
    /// The image of a partition is not a whole number of blocks of 4096 bytes.
    NotWholeBlocks {
        /// The partition of the image.
        partition: PartitionName,
        /// The length of the image in bytes.
        size: u64,
    },
    /// The image of a partition cannot be read.
    Read {
        /// The partition of the image.
        partition: PartitionName,
        /// The error of the read.
        source: SourceError,
    },
    /// The bytes handed in for the image of a partition have another length than the image.
    SizeDiffers {
        /// The partition of the image.
        partition: PartitionName,
        /// The length of the image in bytes.
        listed: u64,
        /// The length of the bytes handed in.
        found: u64,
    },
    /// The release lists another number of operations for the image of a partition than the
    /// image has chunks.
    OperationCount {
        /// The partition of the image.
        partition: PartitionName,
        /// How many operations the release lists.
        listed: usize,
        /// How many chunks the image has.
        chunks: usize,
    },
    /// The data made for a chunk differs from the operation listed for it by the release.
    OperationData(Box<OperationDataDifference>),
    /// A chunk of the image of a partition cannot be compressed.
    Compress {
        /// The partition of the image.
        partition: PartitionName,
        /// The index of the chunk in the image.
        index: usize,
        /// The error of the compressor.
        source: CompressError,
    },
    /// A payload signature is too long for the 32 bits of its length.
    SignatureLenTooLarge {
        /// The length of the signature in bytes.
        len: usize,
    },
    /// A payload signature has another length than the signatures for which the payload is
    /// laid out.
    SignatureLength {
        /// The length for which the payload is laid out, in bytes.
        expected: u32,
        /// The length of the signature in bytes.
        found: usize,
    },
    /// The whole-file signature is longer than the zip comment contains.
    SignatureTooLong {
        /// The length of the signature in bytes.
        len: usize,
    },
    /// The whole-file signature contains the signature of a zip end record, so that a reader
    /// could take the comment for the end of the archive.
    EndRecordInComment,
    /// `apex_info.pb` is not a list of APEX packages.
    ApexInfo(prost::DecodeError),
    /// A property-files value of the metadata is longer than the space reserved for it by
    /// the build before signing.
    PropertyFilesTooLong {
        /// The key of the value.
        key: &'static str,
        /// The length of the value in characters.
        len: usize,
        /// The length reserved for the value by the build.
        reserved: usize,
    },
}

/// The data made for a chunk of a payload image, which differs from the operation listed for
/// the chunk by the release.
#[derive(Debug)]
pub struct OperationDataDifference {
    /// The partition of the image.
    pub partition: PartitionName,
    /// The index of the chunk in the image.
    pub index: usize,
    /// The operation listed by the release.
    pub listed: ChunkOperation,
    /// The length of the data made, in bytes.
    pub found_size: u64,
    /// The SHA-256 digest of the data made.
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
