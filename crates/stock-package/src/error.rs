// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::{fmt, io};

use byte_io::SourceError;
use fs_read::FsReadError;
use sha256::Sha256Digest;
use update_metadata::MetadataReadError;
use zip_records::{EntryContentsError, ZipReadError};

/// Why a stock OTA package or a file in it cannot be read.
#[derive(Debug)]
pub enum PackageError {
    /// The zip archive of the package cannot be read.
    Archive(PackageArchiveError),
    /// The metadata of the payload cannot be read.
    Metadata(MetadataReadError),
    /// The manifest gives a block size of 0.
    ZeroBlockSize,
    /// The payload updates an earlier build, so the package is not a full package.
    Incremental {
        /// The minor version of the payload.
        minor_version: u32,
    },
    /// The payload does not have such a partition.
    PartitionMissing {
        /// The name of the partition.
        partition: String,
    },
    /// The payload does not give the size of a partition.
    PartitionSizeMissing {
        /// The name of the partition.
        partition: String,
    },
    /// An operation of a partition has a type unsupported by the reader.
    UnsupportedOperation {
        /// The name of the partition.
        partition: String,
        /// The type of the operation.
        operation: i32,
    },
    /// The manifest does not give the SHA-256 of the data of an operation.
    OperationHashMissing {
        /// The name of the partition.
        partition: String,
    },
    /// An operation writes blocks outside its partition or over another operation.
    ExtentOutOfRange {
        /// The name of the partition.
        partition: String,
        /// The first block that the operation writes.
        start_block: u64,
        /// The number of blocks written by the operation.
        num_blocks: u64,
    },
    /// The data of an operation lies outside the payload.
    DataOutOfRange {
        /// The name of the partition.
        partition: String,
        /// The offset of the data from the start of the data of the payload.
        offset: u64,
        /// The number of bytes of the data.
        length: u64,
    },
    /// The file system of a partition cannot be read.
    Filesystem {
        /// The name of the partition.
        partition: String,
        /// Why the file system cannot be read.
        source: FsReadError,
    },
    /// A partition does not have a regular file at a path.
    FileMissing {
        /// The name of the partition.
        partition: String,
        /// The path of the file in the partition.
        path: String,
    },
    /// A file of a partition cannot be read.
    FileRead {
        /// The name of the partition.
        partition: String,
        /// The path of the file in the partition.
        path: String,
        /// Why the file cannot be read.
        source: SourceError,
    },
    /// A file of a partition has another SHA-256 than expected.
    FileMismatch {
        /// The name of the partition.
        partition: String,
        /// The path of the file in the partition.
        path: String,
        /// The SHA-256 that the file must have.
        expected: Sha256Digest,
        /// The SHA-256 of the file.
        found: Sha256Digest,
    },
}

impl fmt::Display for PackageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Archive(source) => source.fmt(f),
            Self::Metadata(source) => source.fmt(f),
            Self::ZeroBlockSize => f.write_str("the manifest gives a block size of zero"),
            Self::Incremental { minor_version } => write!(
                f,
                "the payload updates an earlier build (minor version {minor_version}), so it is \
                 not a full package"
            ),
            Self::PartitionMissing { partition } => {
                write!(f, "the payload has no partition {partition}")
            }
            Self::PartitionSizeMissing { partition } => {
                write!(f, "the payload does not give the size of {partition}")
            }
            Self::UnsupportedOperation {
                partition,
                operation,
            } => write!(
                f,
                "an operation of {partition} has type {operation}, which the reader does not \
                 decode"
            ),
            Self::OperationHashMissing { partition } => write!(
                f,
                "the manifest does not give the SHA-256 of the data of an operation of \
                 {partition}"
            ),
            Self::ExtentOutOfRange {
                partition,
                start_block,
                num_blocks,
            } => write!(
                f,
                "an operation of {partition} writes {num_blocks} blocks from block {start_block}, \
                 outside the partition or over another operation"
            ),
            Self::DataOutOfRange {
                partition,
                offset,
                length,
            } => write!(
                f,
                "an operation of {partition} has {length} bytes of data at {offset}, outside the \
                 payload"
            ),
            Self::Filesystem { partition, source } => {
                write!(
                    f,
                    "the filesystem of {partition} could not be read: {source}"
                )
            }
            Self::FileMissing { partition, path } => {
                write!(f, "{partition} has no file {path}")
            }
            Self::FileRead {
                partition,
                path,
                source,
            } => write!(f, "{path} of {partition} could not be read: {source}"),
            Self::FileMismatch {
                partition,
                path,
                expected,
                found,
            } => write!(
                f,
                "{path} of {partition} has the SHA-256 {found}, but {expected} was expected"
            ),
        }
    }
}

impl Error for PackageError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Archive(source) => Some(source),
            Self::FileRead { source, .. } => Some(source),
            Self::Metadata(source) => Some(source),
            Self::Filesystem { source, .. } => Some(source),
            Self::ZeroBlockSize
            | Self::Incremental { .. }
            | Self::PartitionMissing { .. }
            | Self::PartitionSizeMissing { .. }
            | Self::UnsupportedOperation { .. }
            | Self::OperationHashMissing { .. }
            | Self::ExtentOutOfRange { .. }
            | Self::DataOutOfRange { .. }
            | Self::FileMissing { .. }
            | Self::FileMismatch { .. } => None,
        }
    }
}

/// Why the zip archive of an OTA package cannot be read.
#[derive(Debug)]
pub enum PackageArchiveError {
    /// The package cannot be read.
    Read(SourceError),
    /// The package is not a zip archive that this reader reads.
    Zip(ZipReadError),
    /// The archive has no `payload.bin`.
    PayloadMissing,
    /// The archive stores `payload.bin` compressed, so it cannot be used as it is.
    PayloadCompressed,
    /// The file of an entry cannot be read.
    Contents {
        /// The name of the entry.
        name: String,
        /// Why the file cannot be read.
        source: EntryContentsError,
    },
}

impl fmt::Display for PackageArchiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(source) => write!(f, "the package could not be read: {source}"),
            Self::Zip(source) => write!(f, "the package is not a zip archive: {source}"),
            Self::PayloadMissing => {
                f.write_str("the zip archive of the package does not contain payload.bin")
            }
            Self::PayloadCompressed => f.write_str(
                "the package stores payload.bin compressed, so it cannot be used as it is",
            ),
            Self::Contents { name, source } => {
                write!(f, "{name} in the package cannot be read: {source}")
            }
        }
    }
}

impl Error for PackageArchiveError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Read(source) => Some(source),
            Self::Zip(source) => Some(source),
            Self::Contents { source, .. } => Some(source),
            Self::PayloadMissing | Self::PayloadCompressed => None,
        }
    }
}

/// Why a file of a stock package cannot be copied.
#[derive(Debug)]
pub enum CopyFileError {
    /// The file cannot be read from the package.
    Package(Box<PackageError>),
    /// The copy cannot be written.
    Sink(io::Error),
}

impl From<PackageError> for CopyFileError {
    fn from(source: PackageError) -> Self {
        Self::Package(Box::new(source))
    }
}

impl fmt::Display for CopyFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Package(source) => source.fmt(f),
            Self::Sink(source) => write!(f, "the file could not be written: {source}"),
        }
    }
}

impl Error for CopyFileError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Package(source) => Some(source),
            Self::Sink(source) => Some(source),
        }
    }
}
