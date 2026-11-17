// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-or-later

use std::error::Error;
use std::fmt;

use counted::counted;

use crate::{ContentFault, ImagePath, PartitionName, SourceIndex};

#[derive(Debug)]
pub enum ReleaseError {
    Json(serde_json::Error),
    UnsupportedFormat {
        found: u32,
    },
    ImageSourceMissing {
        partition: PartitionName,
        index: SourceIndex,
        sources: usize,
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
    StockFirmwareUnused,
    ImageArchiveWithoutParts,
    TooLarge,
}

impl fmt::Display for ReleaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(source) => write!(f, "the document is not valid: {source}"),
            Self::UnsupportedFormat { found } => write!(
                f,
                "the document has format {found}, but this version reads format 1 only"
            ),
            Self::ImageSourceMissing {
                partition,
                index,
                sources,
            } => write!(
                f,
                "the image of {partition} is fetched from source {}, but the release lists {}",
                index.0,
                counted(*sources, "source", "sources")
            ),
            Self::Content {
                partition,
                path,
                fault,
            } => match fault {
                ContentFault::SourceMissing { index, sources } => write!(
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
                ContentFault::StockFirmwareMissing => write!(
                    f,
                    "{path} of the image of {partition} is read from the stock firmware, but the \
                     release has none"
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
            Self::StockFirmwareUnused => f.write_str(
                "the release has a stock firmware, but no file of its images is read from it",
            ),
            Self::ImageArchiveWithoutParts => {
                f.write_str("the stock firmware is an image archive without parts")
            }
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
            | Self::ImageSourceMissing { .. }
            | Self::Content { .. }
            | Self::FlashedImageMissing { .. }
            | Self::PayloadImageMissing { .. }
            | Self::UpdateSuperWithoutSuper
            | Self::LogicalMismatch { .. }
            | Self::StockFirmwareUnused
            | Self::ImageArchiveWithoutParts
            | Self::TooLarge => None,
        }
    }
}
