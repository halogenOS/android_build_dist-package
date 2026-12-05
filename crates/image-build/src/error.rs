// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::fmt;
use std::io;

use byte_io::SourceError;
use fs_read::FsReadError;
use lz4hc::CompressError;
use release::ImagePath;
use sha256::Sha256Digest;
use sparse_image::SparseImageError;

use crate::{AppImportApkError, DeltaError, DexImportJarError, SignatureCutError, StockFixupError};

/// Why an image cannot be built from its free bytes and its files.
#[derive(Debug)]
pub enum ImageBuildError {
    /// The fixups of a stock file cannot be made.
    StockFixup {
        /// The path of the file in the image.
        path: ImagePath,
        /// Why the fixups cannot be made.
        source: StockFixupError,
    },
    /// The installed jar of a dex import cannot be made.
    DexImport {
        /// The path of the file in the image.
        path: ImagePath,
        /// Why the jar cannot be made.
        source: DexImportJarError,
    },
    /// The signed APK of an app import cannot be made.
    AppImport {
        /// The path of the file in the image.
        path: ImagePath,
        /// Why the APK cannot be made.
        source: AppImportApkError,
    },
    /// The signature of an APK cannot be added again.
    SignatureCut {
        /// The path of the file in the image.
        path: ImagePath,
        /// Why the signature cannot be added.
        source: SignatureCutError,
    },
    /// The edit of a fetched file cannot be applied.
    Edit {
        /// The path of the file in the image.
        path: ImagePath,
        /// Why the edit cannot be applied.
        source: DeltaError,
    },
    /// The sparse image of the free bytes cannot be read.
    SparseHeaders(SparseImageError),
    /// The file system of the image cannot be opened.
    OpenImage(FsReadError),
    /// Where the image stores the bytes of a file cannot be read.
    StoredFile {
        /// The path of the file in the image.
        path: ImagePath,
        /// Why the place cannot be read.
        source: FsReadError,
    },
    /// A file of the build is not a regular file of the image.
    NotRegularFile {
        /// The path of the file in the image.
        path: ImagePath,
    },
    /// The image gives a file another size than its content or its installed bytes have.
    SizeDiffers {
        /// The path of the file in the image.
        path: ImagePath,
        /// The size given to the file by the image.
        image_size: u64,
        /// The size of the content of the file, or the length of its installed bytes.
        content_size: u64,
    },
    /// The physical clusters of a file do not follow the order in which mkfs.erofs writes them.
    RunNotAtQueueHead {
        /// The path of the file in the image.
        path: ImagePath,
        /// The offset in the file at which the physical cluster starts.
        file_offset: u64,
    },
    /// The bytes of a file lie on bytes of another file or past the end of the image.
    PlaceTaken {
        /// The path of the file in the image.
        path: ImagePath,
        /// The offset in the image of the bytes.
        image_offset: u64,
    },
    /// A physical cluster of a file cannot be compressed.
    Compress {
        /// The path of the file in the image.
        path: ImagePath,
        /// The offset in the file at which the physical cluster starts.
        file_offset: u64,
        /// Why the cluster cannot be compressed.
        source: CompressError,
    },
    /// A physical cluster compressed again has another length than in the image.
    Recompressed {
        /// The path of the file in the image.
        path: ImagePath,
        /// The offset in the file at which the physical cluster starts.
        file_offset: u64,
        /// The number of bytes of the cluster compressed again.
        recompressed_len: u64,
        /// The number of bytes of the cluster in the image.
        image_len: u64,
    },
    /// The content of a file cannot be read.
    Content {
        /// The path of the file in the image.
        path: ImagePath,
        /// Why the content cannot be read.
        source: SourceError,
    },
    /// The free bytes cannot be read.
    ReadFreeBytes(SourceError),
    /// The image cannot be written.
    Output(io::Error),
}

impl fmt::Display for ImageBuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StockFixup { path, source } => write!(f, "the file of {path}: {source}"),
            Self::DexImport { path, source } => write!(f, "the file of {path}: {source}"),
            Self::AppImport { path, source } => write!(f, "the file of {path}: {source}"),
            Self::SignatureCut { path, source } => write!(f, "the file of {path}: {source}"),
            Self::Edit { path, source } => write!(f, "the file of {path}: {source}"),
            Self::SparseHeaders(source) => write!(
                f,
                "the sparse image of the free bytes cannot be read: {source}"
            ),
            Self::OpenImage(source) => {
                write!(f, "the filesystem of the image cannot be opened: {source}")
            }
            Self::StoredFile { path, source } => write!(
                f,
                "where the image stores the bytes of {path} cannot be read: {source}"
            ),
            Self::NotRegularFile { path } => {
                write!(f, "{path} is not a regular file of the image")
            }
            Self::SizeDiffers {
                path,
                image_size,
                content_size,
            } => write!(
                f,
                "the image gives {path} {image_size} bytes, and its content has {content_size}"
            ),
            Self::RunNotAtQueueHead { path, file_offset } => write!(
                f,
                "the pclusters of {path} do not follow the queue of mkfs.erofs at byte \
                 {file_offset} of the file"
            ),
            Self::PlaceTaken { path, image_offset } => write!(
                f,
                "the bytes of {path} at byte {image_offset} of the image lie on part of the bytes \
                 of another file or behind the end of the image"
            ),
            Self::Compress {
                path,
                file_offset,
                source,
            } => write!(
                f,
                "the pcluster of {path} at byte {file_offset} of the file: {source}"
            ),
            Self::Recompressed {
                path,
                file_offset,
                recompressed_len,
                image_len,
            } => write!(
                f,
                "the pcluster of {path} at byte {file_offset} of the file contains \
                 {recompressed_len} bytes when compressed again, and {image_len} in the image"
            ),
            Self::Content { path, source } => {
                write!(f, "the content of {path} cannot be read: {source}")
            }
            Self::ReadFreeBytes(source) => write!(f, "the free bytes cannot be read: {source}"),
            Self::Output(source) => write!(f, "the image cannot be stored: {source}"),
        }
    }
}

impl Error for ImageBuildError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::StockFixup { source, .. } => Some(source),
            Self::DexImport { source, .. } => Some(source),
            Self::AppImport { source, .. } => Some(source),
            Self::SignatureCut { source, .. } => Some(source),
            Self::Edit { source, .. } => Some(source),
            Self::SparseHeaders(source) => Some(source),
            Self::OpenImage(source) | Self::StoredFile { source, .. } => Some(source),
            Self::Compress { source, .. } => Some(source),
            Self::Content { source, .. } | Self::ReadFreeBytes(source) => Some(source),
            Self::Output(source) => Some(source),
            Self::NotRegularFile { .. }
            | Self::SizeDiffers { .. }
            | Self::RunNotAtQueueHead { .. }
            | Self::PlaceTaken { .. }
            | Self::Recompressed { .. } => None,
        }
    }
}

/// A failure of [`crate::build_stored_image`]: a stored file of the image that the caller did not
/// give, or the build.
#[derive(Debug)]
pub enum StoredImageBuildError {
    /// The stored files miss a file of the image.
    FileMissing {
        /// The SHA-256 of the missing file.
        sha256: Sha256Digest,
    },
    /// The image cannot be built.
    Build(ImageBuildError),
}

impl fmt::Display for StoredImageBuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FileMissing { sha256 } => {
                write!(f, "the stored file {sha256} of the image is missing")
            }
            Self::Build(source) => source.fmt(f),
        }
    }
}

impl Error for StoredImageBuildError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::FileMissing { .. } => None,
            Self::Build(source) => Some(source),
        }
    }
}
