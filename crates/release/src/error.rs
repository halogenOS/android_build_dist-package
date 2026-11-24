// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::fmt;

use counted::counted;

use crate::{ContentFault, ImagePath, PartitionName, SourceFault, SourceIndex};

#[derive(Debug)]
pub enum ReleaseError {
    Json(serde_json::Error),
    UnsupportedFormat {
        found: u32,
    },
    ImageSource {
        partition: PartitionName,
        fault: SourceFault,
    },
    Content {
        partition: PartitionName,
        path: ImagePath,
        fault: ContentFault,
    },
    FlashedImageMissing {
        partition: PartitionName,
    },
    PayloadImageMissing {
        partition: PartitionName,
    },
    UpdateSuperWithoutSuper,
    LogicalMismatch {
        partition: PartitionName,
        logical: bool,
    },
    SourceUnused {
        index: SourceIndex,
    },
    ImageArchiveWithoutParts {
        index: SourceIndex,
    },
    TooLarge,
}

impl fmt::Display for ReleaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(source) => write!(f, "the document is not valid: {source}"),
            Self::UnsupportedFormat { found } => write!(
                f,
                "the document has format {found}, but this version reads formats 1 and 2 only"
            ),
            Self::ImageSource {
                partition,
                fault: SourceFault::Missing { index, sources },
            } => write!(
                f,
                "the image of {partition} is fetched from source {}, but the release lists {}",
                index.0,
                counted(*sources, "source", "sources")
            ),
            Self::ImageSource {
                partition,
                fault: SourceFault::WrongKind { index, needed },
            } => write!(
                f,
                "the image of {partition} is fetched from source {}, which is not {needed}",
                index.0
            ),
            Self::Content {
                partition,
                path,
                fault,
            } => match fault {
                ContentFault::Source(SourceFault::Missing { index, sources }) => write!(
                    f,
                    "{path} of the image of {partition} is fetched from source {}, but the release \
                     lists {}",
                    index.0,
                    counted(*sources, "source", "sources")
                ),
                ContentFault::SignatureOutsideBlob { offset, blob_size } => write!(
                    f,
                    "{path} of the image of {partition} puts its signature at byte {offset} of a \
                     blob of {}",
                    counted(*blob_size, "byte", "bytes")
                ),
                ContentFault::ChangedSizeDiffers { listed, changed } => write!(
                    f,
                    "{path} of the image of {partition} is listed with {}, and the change of its \
                     stock file makes {}",
                    counted(*listed, "byte", "bytes"),
                    counted(*changed, "byte", "bytes")
                ),
                ContentFault::Source(SourceFault::WrongKind { index, needed }) => write!(
                    f,
                    "{path} of the image of {partition} is fetched from source {}, which is not \
                     {needed}",
                    index.0
                ),
                ContentFault::Delta(fault) => {
                    write!(f, "{path} of the image of {partition}: {fault}")
                }
            },
            Self::FlashedImageMissing { partition } => write!(
                f,
                "the install flashes {partition}, but the release has no image of it"
            ),
            Self::PayloadImageMissing { partition } => write!(
                f,
                "the payload of the package writes {partition}, but the release has no image of it"
            ),
            Self::UpdateSuperWithoutSuper => {
                f.write_str("the install updates the super partition, but the package has none")
            }
            Self::LogicalMismatch {
                partition,
                logical: true,
            } => write!(
                f,
                "the install flashes {partition} as a logical partition, but no group of the \
                 super partition has it"
            ),
            Self::LogicalMismatch {
                partition,
                logical: false,
            } => write!(
                f,
                "the install flashes {partition} as a physical partition, but a group of the \
                 super partition has it"
            ),
            Self::SourceUnused { index } => write!(
                f,
                "the release lists source {}, but no image and no file of its images is fetched \
                 from it",
                index.0
            ),
            Self::ImageArchiveWithoutParts { index } => write!(
                f,
                "source {} of the release is an image archive without parts",
                index.0
            ),
            Self::TooLarge => {
                f.write_str("the lengths of the release add up to 2^64 bytes or more")
            }
        }
    }
}

impl Error for ReleaseError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Json(source) => Some(source),
            Self::UnsupportedFormat { .. }
            | Self::ImageSource { .. }
            | Self::Content { .. }
            | Self::FlashedImageMissing { .. }
            | Self::PayloadImageMissing { .. }
            | Self::UpdateSuperWithoutSuper
            | Self::LogicalMismatch { .. }
            | Self::SourceUnused { .. }
            | Self::ImageArchiveWithoutParts { .. }
            | Self::TooLarge => None,
        }
    }
}
