// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::fmt;

use counted::counted;

use crate::{
    ContentFault, FormatVersion, ImagePath, PartitionName, Requirement, SourceFault, SourceIndex,
};

/// Why a document is not a release readable by this version.
#[derive(Debug)]
pub enum ReleaseError {
    /// The document is not JSON of a release.
    Json(serde_json::Error),
    /// The document has a format unsupported by this version.
    UnsupportedFormat {
        /// The format of the document.
        found: u32,
    },
    /// An image refers to a source not listed by the release, or to one of the wrong kind.
    ImageSource {
        /// The partition of the image.
        partition: PartitionName,
        /// What is wrong with the source.
        fault: SourceFault,
    },
    /// A file of a built image does not fit the release.
    Content {
        /// The partition of the image.
        partition: PartitionName,
        /// The path of the file in the image.
        path: ImagePath,
        /// What is wrong with the file.
        fault: ContentFault,
    },
    /// The install flashes a partition without an image.
    FlashedImageMissing {
        /// The partition.
        partition: PartitionName,
    },
    /// The payload of the package writes a partition without an image.
    PayloadImageMissing {
        /// The partition.
        partition: PartitionName,
    },
    /// The install updates the super partition of a package without one.
    UpdateSuperWithoutSuper,
    /// The install flashes a partition as logical when the groups of the super partition
    /// do not have it, or as physical when one has it.
    LogicalMismatch {
        /// The partition.
        partition: PartitionName,
        /// Whether the install flashes the partition as logical.
        logical: bool,
    },
    /// A step flashes the other slot of a partition without being able to write it.
    OtherSlotUnwritable(OtherSlotUnwritable),
    /// The release lists a source unused by the images and files.
    SourceUnused {
        /// The source.
        index: SourceIndex,
    },
    /// An image archive among the sources does not have parts.
    ImageArchiveWithoutParts {
        /// The source.
        index: SourceIndex,
    },
    /// A requirement is of a kind not listed by the format of the document.
    RequirementInOlderFormat(RequirementInOlderFormat),
    /// The format lists the uncompressed payload, but the package does not list one.
    UncompressedPayloadMissing {
        /// The format of the document.
        format: FormatVersion,
    },
    /// The package lists an uncompressed payload in a format that does not list one.
    UncompressedPayloadInOlderFormat {
        /// The format of the document.
        format: FormatVersion,
    },
    /// The sizes of the uncompressed payload do not add up to its metadata, the bytes of its
    /// images and its signatures.
    UncompressedPayloadLayout {
        /// The number of bytes of the header and the manifest of the payload.
        metadata_size: u64,
        /// The number of bytes of the metadata file.
        metadata_file_size: u64,
        /// The number of bytes of the signatures.
        signatures_len: u64,
        /// The number of bytes of the images of the payload, none when they add up to more than
        /// `u64::MAX`.
        images_size: Option<u64>,
        /// The number of bytes of the payload.
        size: u64,
    },
    /// The super partition lists snapshot compression in a format that does not list it.
    SnapshotCompressionInOlderFormat {
        /// The format of the document.
        format: FormatVersion,
    },
    /// The snapshot compression of the super partition does not fit the release.
    SnapshotCompression(SnapshotCompressionFault),
    /// The lengths of the release add up to 2^64 bytes or more.
    TooLarge,
}

impl fmt::Display for ReleaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(source) => write!(f, "the document is not valid: {source}"),
            Self::UnsupportedFormat { found } => write!(
                f,
                "the document has format {found}, but this version reads formats 1 to {} only",
                FormatVersion::LATEST.number()
            ),
            Self::ImageSource { partition, fault } => write_image_source(f, partition, *fault),
            Self::Content {
                partition,
                path,
                fault,
            } => write_content_fault(f, partition, path, fault),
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
            Self::OtherSlotUnwritable(fault) => fault.fmt(f),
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
            Self::RequirementInOlderFormat(fault) => fault.fmt(f),
            Self::UncompressedPayloadMissing { format } => write!(
                f,
                "the document has format {}, which lists the uncompressed payload, but its \
                 package lists none",
                format.number()
            ),
            Self::UncompressedPayloadInOlderFormat { format } => write!(
                f,
                "the package lists an uncompressed payload, but the document has format {}, \
                 which does not list one",
                format.number()
            ),
            Self::UncompressedPayloadLayout {
                metadata_size,
                metadata_file_size,
                signatures_len,
                images_size,
                size,
            } => write_payload_layout(
                f,
                *metadata_size,
                *metadata_file_size,
                *signatures_len,
                *images_size,
                *size,
            ),
            Self::SnapshotCompressionInOlderFormat { format } => write!(
                f,
                "the super partition lists snapshot compression, but the document has format {}, \
                 which does not list it",
                format.number()
            ),
            Self::SnapshotCompression(fault) => fault.fmt(f),
            Self::TooLarge => {
                f.write_str("the lengths of the release add up to 2^64 bytes or more")
            }
        }
    }
}

/// Why the snapshot compression of the super partition does not fit the release.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SnapshotCompressionFault {
    /// The snapshot compression sets neither compression settings nor per-partition COW estimates.
    Empty,
    /// A partition entry sets neither the COW size nor the maximum operation count.
    EmptyEstimate {
        /// The partition.
        partition: PartitionName,
    },
    /// A partition with a COW estimate is not in any group of the super partition.
    NotInSuper {
        /// The partition.
        partition: PartitionName,
    },
    /// A partition with a COW estimate is not written by the payload of the package.
    NotInPayload {
        /// The partition.
        partition: PartitionName,
    },
}

impl fmt::Display for SnapshotCompressionFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str(
                "the super partition lists snapshot compression with no settings and no partition \
                 estimates",
            ),
            Self::EmptyEstimate { partition } => write!(
                f,
                "the snapshot compression lists {partition} with no COW size and no operation \
                 count limit"
            ),
            Self::NotInSuper { partition } => write!(
                f,
                "the snapshot compression lists a COW estimate for {partition}, but no group of \
                 the super partition has it"
            ),
            Self::NotInPayload { partition } => write!(
                f,
                "the snapshot compression lists a COW estimate for {partition}, but the payload \
                 of the package does not write it"
            ),
        }
    }
}

/// A requirement limited to one product or of the variant, a slot or the type of a partition, in
/// a format before 4, which lists only requirements of the product and the versions.
#[derive(Debug)]
pub struct RequirementInOlderFormat {
    /// The format of the document.
    pub format: FormatVersion,
    /// The requirement.
    pub requirement: Requirement,
}

impl fmt::Display for RequirementInOlderFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the release requires {}", self.requirement.variable)?;
        if let Some(product) = &self.requirement.for_product {
            write!(f, " on the product {product}")?;
        }
        write!(
            f,
            ", but the document has format {}, which lists only requirements of the product and \
             the versions on every product",
            self.format.number()
        )
    }
}

/// A step that flashes the other slot of `partition`, which is logical or not written by the
/// payload of the package.
#[derive(Debug)]
pub struct OtherSlotUnwritable {
    /// The partition whose other slot the step flashes.
    pub partition: PartitionName,
    /// Whether the step flashes `partition` as a logical partition.
    pub logical: bool,
}

impl fmt::Display for OtherSlotUnwritable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let partition = &self.partition;
        if self.logical {
            write!(
                f,
                "the install flashes the other slot of {partition}, but it is a logical partition"
            )
        } else {
            write!(
                f,
                "the install flashes the other slot of {partition}, but the payload of the package \
                 does not write it"
            )
        }
    }
}

fn write_image_source(
    f: &mut fmt::Formatter<'_>,
    partition: &PartitionName,
    fault: SourceFault,
) -> fmt::Result {
    match fault {
        SourceFault::Missing { index, sources } => write!(
            f,
            "the image of {partition} is fetched from source {}, but the release lists {}",
            index.0,
            counted(sources, "source", "sources")
        ),
        SourceFault::WrongKind { index, needed } => write!(
            f,
            "the image of {partition} is fetched from source {}, which is not {needed}",
            index.0
        ),
    }
}

fn write_payload_layout(
    f: &mut fmt::Formatter<'_>,
    metadata_size: u64,
    metadata_file_size: u64,
    signatures_len: u64,
    images_size: Option<u64>,
    size: u64,
) -> fmt::Result {
    write!(
        f,
        "the uncompressed payload lists a metadata size of {metadata_size} bytes, a metadata file \
         of {metadata_file_size} bytes, signatures of {signatures_len} bytes and a size of {size} \
         bytes, and its images "
    )?;
    match images_size {
        Some(images_size) => write!(f, "have {images_size} bytes")?,
        None => f.write_str("add up to 2^64 bytes or more")?,
    }
    f.write_str(
        ", but the metadata file is the metadata and one signatures message, and the payload is \
         the metadata file, the image bytes and the signatures",
    )
}

fn write_content_fault(
    f: &mut fmt::Formatter<'_>,
    partition: &PartitionName,
    path: &ImagePath,
    fault: &ContentFault,
) -> fmt::Result {
    match fault {
        ContentFault::Source(SourceFault::Missing { index, sources }) => write!(
            f,
            "{path} of the image of {partition} is fetched from source {}, but the release \
             lists {}",
            index.0,
            counted(*sources, "source", "sources")
        ),
        ContentFault::SignatureOutsideBlob { offset, file_size } => write!(
            f,
            "{path} of the image of {partition} puts its signature at byte {offset} of a \
             blob of {}",
            counted(*file_size, "byte", "bytes")
        ),
        ContentFault::SignatureOutsideStockFile { offset, file_size } => write!(
            f,
            "{path} of the image of {partition} puts its signature at byte {offset} of a \
             stock file of {}",
            counted(*file_size, "byte", "bytes")
        ),
        ContentFault::AppImportOutsideInstalledFile { offset, file_size } => write!(
            f,
            "{path} of the image of {partition} puts the signature of its app import at \
             byte {offset} of an installed file of {}",
            counted(*file_size, "byte", "bytes")
        ),
        ContentFault::FixedSizeMissing { fixups } => write!(
            f,
            "{path} of the image of {partition} is changed after {}, but its change does \
             not list the size of the file that they make",
            counted(*fixups, "fixup", "fixups")
        ),
        ContentFault::FixedSizeWithoutFixups { fixed_size } => write!(
            f,
            "{path} of the image of {partition} lists {} as the size of its stock file \
             after fixups, but it has no fixups",
            counted(*fixed_size, "byte", "bytes")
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
        ContentFault::StockSpanInOlderFormat { format } => write!(
            f,
            "{path} of the image of {partition} lists the span of its stock file, but the \
             document has format {}, which lists no spans",
            format.number()
        ),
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
            | Self::OtherSlotUnwritable(_)
            | Self::SourceUnused { .. }
            | Self::ImageArchiveWithoutParts { .. }
            | Self::RequirementInOlderFormat(_)
            | Self::UncompressedPayloadMissing { .. }
            | Self::UncompressedPayloadInOlderFormat { .. }
            | Self::UncompressedPayloadLayout { .. }
            | Self::SnapshotCompressionInOlderFormat { .. }
            | Self::SnapshotCompression(_)
            | Self::TooLarge => None,
        }
    }
}
