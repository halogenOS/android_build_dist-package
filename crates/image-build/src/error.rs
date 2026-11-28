// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::fmt;
use std::io;

use byte_io::SourceError;
use fs_read::FsReadError;
use lz4hc::CompressError;
use release::ImagePath;
use sparse_image::SparseImageError;

use crate::{AppImportApkError, DeltaError, DexImportJarError, SignatureCutError, StockFixupError};

#[derive(Debug)]
pub enum ImageBuildError {
    StockFixup {
        path: ImagePath,
        source: StockFixupError,
    },
    DexImport {
        path: ImagePath,
        source: DexImportJarError,
    },
    AppImport {
        path: ImagePath,
        source: AppImportApkError,
    },
    SignatureCut {
        path: ImagePath,
        source: SignatureCutError,
    },
    Edit {
        path: ImagePath,
        source: DeltaError,
    },
    SparseHeaders(SparseImageError),
    OpenImage(FsReadError),
    StoredFile {
        path: ImagePath,
        source: FsReadError,
    },
    NotRegularFile {
        path: ImagePath,
    },
    SizeDiffers {
        path: ImagePath,
        image_size: u64,
        content_size: u64,
    },
    RunNotAtQueueHead {
        path: ImagePath,
        file_offset: u64,
    },
    PlaceTaken {
        path: ImagePath,
        image_offset: u64,
    },
    Compress {
        path: ImagePath,
        file_offset: u64,
        source: CompressError,
    },
    Recompressed {
        path: ImagePath,
        file_offset: u64,
        recompressed_len: u64,
        image_len: u64,
    },
    Content {
        path: ImagePath,
        source: SourceError,
    },
    ReadFreeBytes(SourceError),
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

/// A failure of [`crate::build_stored_image`]: the lookup of a stored file of the image, or the
/// build.
#[derive(Debug)]
pub enum StoredImageBuildError<E> {
    StoredFile(E),
    Build(ImageBuildError),
}

impl<E: fmt::Display> fmt::Display for StoredImageBuildError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StoredFile(source) => {
                write!(f, "a stored file of the image is missing: {source}")
            }
            Self::Build(source) => source.fmt(f),
        }
    }
}

impl<E: Error + 'static> Error for StoredImageBuildError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::StoredFile(source) => Some(source),
            Self::Build(source) => Some(source),
        }
    }
}
