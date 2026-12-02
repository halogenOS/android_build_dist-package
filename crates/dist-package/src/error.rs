// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::fmt;
use std::io;
use std::path::PathBuf;

use apk_signature::SplitError;
use app_import::AppImportError;
use byte_io::SourceError;
use dex_import::DexImportError;
use failure_text::REPORT_DEFECT;
use fs_read::FsReadError;
use image_build::ImageBuildError;
use release::{
    InvalidText, InvalidVariable, PartitionName, ReleaseError, ReleaseFile, SuperGroupName,
};
use sbom::{CreatedOutsideSpdxYears, SbomError};
use sparse_image::{SparseImageError, SparseWriteError};
use zip_records::ZipReadError;

use crate::image_contents::UnfreeCopy;
use crate::image_file_fault::ImageFileFault;
use crate::repository_sbom::RepositoryListError;
use crate::signed_package::SignedPackageError;
use crate::uncompressed_payload::UncompressedPayloadError;
use crate::unfree_files::{StockFileSpansError, UnfreeFilesError};

#[derive(Debug)]
pub(crate) enum BuildFileFault {
    UnknownLine(String),
    InvalidVariable {
        line: String,
        source: InvalidVariable,
    },
    InvalidRequirementText {
        line: String,
        source: InvalidText,
    },
    MissingValue(String),
    InvalidNumber {
        key: String,
        value: String,
    },
    UnknownValue {
        key: String,
        value: String,
    },
    InvalidText(InvalidText),
    UpdateSuperWithoutSuper {
        settings: &'static str,
        key: &'static str,
    },
    OutsideSbomYears {
        key: &'static str,
        source: CreatedOutsideSpdxYears,
    },
}

impl fmt::Display for BuildFileFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownLine(line) => {
                write!(f, "the line {line:?} is not a line read by the command")
            }
            Self::InvalidVariable { line, source } => write!(f, "in the line {line:?}, {source}"),
            Self::InvalidRequirementText { line, source } => {
                write!(f, "in the line {line:?}, {source}")
            }
            Self::MissingValue(key) => write!(f, "{key} is not set"),
            Self::InvalidNumber { key, value } => {
                write!(f, "{key} is {value:?}, which is not a whole number")
            }
            Self::UnknownValue { key, value } => {
                write!(
                    f,
                    "{key} contains {value:?}, which is not a partition of the build"
                )
            }
            Self::InvalidText(source) => source.fmt(f),
            Self::UpdateSuperWithoutSuper { settings, key } => write!(
                f,
                "the install runs update-super, but {settings} does not set {key}, so the build \
                 has no super partition"
            ),
            Self::OutsideSbomYears { key, source } => write!(f, "{key}: {source}"),
        }
    }
}

#[derive(Debug)]
pub(crate) enum ChangeCause {
    LfsPointer,
    NotSigned(SplitError),
    SignedDirectory(ZipReadError),
    StartDiffers {
        offset: u64,
        signapk: SignapkDifference,
    },
    DexImport(DexImportError),
    DexImportDiffers,
}

impl fmt::Display for ChangeCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LfsPointer => f.write_str("the file of the source is a Git LFS pointer"),
            Self::NotSigned(source) => write!(f, "no signature can be cut off: {source}"),
            Self::SignedDirectory(source) => write!(
                f,
                "the central directory of the signed file cannot be read: {source}"
            ),
            Self::StartDiffers { offset, signapk } => write!(
                f,
                "the bytes before the signature at offset {offset} are neither the start of the \
                 file of the source nor the entries that signapk writes for it: {signapk}"
            ),
            Self::DexImport(source) => write!(
                f,
                "the jar installed for the file of the source in a dex_import module cannot be \
                 made: {source}"
            ),
            Self::DexImportDiffers => f.write_str(
                "the jar installed for the file of the source in a dex_import module has other \
                 bytes",
            ),
        }
    }
}

#[derive(Debug)]
pub(crate) enum SignapkDifference {
    Unmade(AppImportError),
    Bytes { at: u64 },
}

impl fmt::Display for SignapkDifference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unmade(source) => write!(f, "those entries cannot be made: {source}"),
            Self::Bytes { at } => write!(f, "those entries differ from byte {at} on"),
        }
    }
}

#[derive(Debug)]
pub(crate) enum CommandError {
    Read {
        path: PathBuf,
        source: io::Error,
    },
    Write {
        path: PathBuf,
        source: io::Error,
    },
    BuildFile {
        file: PathBuf,
        fault: BuildFileFault,
    },
    UnfreeFiles {
        path: PathBuf,
        source: UnfreeFilesError,
    },
    StockFileSpans {
        path: PathBuf,
        source: StockFileSpansError,
    },
    SignedPackage {
        path: PathBuf,
        source: SignedPackageError,
    },
    UncompressedPayload {
        path: PathBuf,
        source: UncompressedPayloadError,
    },
    Repositories(RepositoryListError),
    Sbom(SbomError),
    SparseImage {
        path: PathBuf,
        source: SparseImageError,
    },
    ReadImage {
        path: PathBuf,
        source: SourceError,
    },
    Walk {
        partition: PartitionName,
        source: FsReadError,
    },
    ImagePath {
        partition: PartitionName,
        source: InvalidText,
    },
    ImageFile {
        partition: PartitionName,
        path: String,
        fault: Box<ImageFileFault>,
    },
    FreeBytes {
        partition: PartitionName,
        source: SparseWriteError,
    },
    BuildImage {
        partition: PartitionName,
        source: ImageBuildError,
    },
    ImageBytesDiffer {
        partition: PartitionName,
        offset: u64,
    },
    OurFileUnfree(UnfreeCopy),
    SuperGroupFull {
        group: SuperGroupName,
        needed: u64,
        size: u64,
    },
    Release(ReleaseError),
    Json(serde_json::Error),
}

impl CommandError {
    pub(crate) fn next_step(&self) -> &'static str {
        match self {
            Self::Read { .. } | Self::Write { .. } => {
                "Check that the path exists and that this user may read and write there, then run \
                 the command again."
            }
            Self::BuildFile {
                fault: BuildFileFault::UpdateSuperWithoutSuper { .. },
                ..
            } => {
                "Check that the files of the build come from one build. If they do, build the \
                 device again with that setting set to true, or with no update-super in its \
                 install."
            }
            Self::BuildFile { .. }
            | Self::ImagePath { .. }
            | Self::FreeBytes {
                source: SparseWriteError::BlockCount { .. },
                ..
            } => {
                "The build has content that releases do not support yet. Report this message to \
                 the developers of dist-package."
            }
            Self::UnfreeFiles { source, .. } => source.next_step(),
            Self::StockFileSpans { source, .. } => source.next_step(),
            Self::Repositories(source) => source.next_step(),
            Self::Sbom(source) => source.next_step(),
            Self::SignedPackage { source, .. } => source.next_step(),
            Self::UncompressedPayload { source, .. } => source.next_step(),
            Self::SparseImage { .. }
            | Self::ReadImage { .. }
            | Self::Walk { .. }
            | Self::FreeBytes { .. } => {
                "Check that the target-files directory is complete and that no build writes to it, \
                 then run the command again."
            }
            Self::ImageFile { fault, .. } => fault.next_step(),
            Self::OurFileUnfree(_) => {
                "List the file as unfree with its public source, or install other bytes there, \
                 then build again."
            }
            Self::SuperGroupFull { .. } => {
                "Make the images smaller or the group larger, then build again."
            }
            Self::BuildImage { .. }
            | Self::ImageBytesDiffer { .. }
            | Self::Release(_)
            | Self::Json(_) => REPORT_DEFECT,
        }
    }
}

impl fmt::Display for CommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read { path, source } => write!(f, "{} cannot be read: {source}", path.display()),
            Self::Write { path, source } => {
                write!(f, "{} cannot be written: {source}", path.display())
            }
            Self::BuildFile { file, fault } => {
                write!(f, "in {} of the build, {fault}", file.display())
            }
            Self::UnfreeFiles { path, source } => write!(f, "{}: {source}", path.display()),
            Self::StockFileSpans { path, source } => write!(f, "{}: {source}", path.display()),
            Self::SignedPackage { path, source } => write!(f, "{}: {source}", path.display()),
            Self::UncompressedPayload { path, source } => {
                write!(f, "{}: {source}", path.display())
            }
            Self::Repositories(source) => source.fmt(f),
            Self::Sbom(source) => write!(f, "{}: {source}", ReleaseFile::Sbom.name()),
            Self::SparseImage { path, source } => {
                write!(f, "{} cannot be read: {source}", path.display())
            }
            Self::ReadImage { path, source } => {
                write!(f, "{} cannot be read: {source}", path.display())
            }
            Self::Walk { partition, source } => {
                write!(f, "the {partition} image cannot be read: {source}")
            }
            Self::ImagePath { partition, source } => {
                write!(
                    f,
                    "the {partition} image has a path that releases do not allow: {source}"
                )
            }
            Self::ImageFile {
                partition,
                path,
                fault,
            } => write!(f, "{path} of the {partition} image {fault}"),
            Self::FreeBytes { partition, source } => write!(
                f,
                "the free bytes of the {partition} image cannot be written: {source}"
            ),
            Self::BuildImage { partition, source } => {
                write!(f, "the {partition} image cannot be built: {source}")
            }
            Self::ImageBytesDiffer { partition, offset } => write!(
                f,
                "the {partition} image built from the dist package differs from the image made by \
                 the build at byte {offset}"
            ),
            Self::OurFileUnfree(copy) => copy.fmt(f),
            Self::SuperGroupFull {
                group,
                needed,
                size,
            } => write!(
                f,
                "the images of the super group {group} need {needed} bytes, but the group has \
                 {size}"
            ),
            Self::Release(source) => write!(f, "the release is not consistent: {source}"),
            Self::Json(source) => write!(f, "the JSON text cannot be written: {source}"),
        }
    }
}

impl Error for CommandError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Read { source, .. } | Self::Write { source, .. } => Some(source),
            Self::UnfreeFiles { source, .. } => Some(source),
            Self::StockFileSpans { source, .. } => Some(source),
            Self::SignedPackage { source, .. } => Some(source),
            Self::UncompressedPayload { source, .. } => Some(source),
            Self::Repositories(source) => Some(source),
            Self::Sbom(source) => Some(source),
            Self::SparseImage { source, .. } => Some(source),
            Self::Walk { source, .. } => Some(source),
            Self::ImagePath { source, .. } => Some(source),
            Self::ReadImage { source, .. } => Some(source),
            Self::ImageFile { fault, .. } => Some(&**fault),
            Self::FreeBytes { source, .. } => Some(source),
            Self::BuildImage { source, .. } => Some(source),
            Self::Release(source) => Some(source),
            Self::Json(source) => Some(source),
            Self::BuildFile { .. }
            | Self::ImageBytesDiffer { .. }
            | Self::OurFileUnfree(_)
            | Self::SuperGroupFull { .. } => None,
        }
    }
}
