// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

//! Full stock OTA packages read in place: the images of their partitions decoded from the payload,
//! and the files of those images, with the ranges of the package that contain them.

#![forbid(unsafe_code)]

mod archive;
mod error;
mod files;
mod operation;
mod package_files;
mod partition;
/// A small stock OTA package with one EROFS partition, for tests.
#[cfg(feature = "testing")]
pub mod testing;
#[cfg(test)]
mod tests;

use std::ops::Range;
use std::rc::Rc;

use byte_io::ByteSource;
use update_metadata::{DeltaArchiveManifest, FULL_PAYLOAD_MINOR_VERSION, PayloadMetadata};

pub use archive::{PackageArchive, PayloadEntry};
pub use error::{CopyFileError, PackageArchiveError, PackageError};
pub use files::{PartitionFile, PartitionFiles};
pub use package_files::{PackageFile, PackageFiles};

use crate::partition::PartitionImage;

pub(crate) struct OpenedPartition {
    pub(crate) image: Rc<PartitionImage>,
    pub(crate) files: PartitionFiles,
}

pub(crate) struct StockPackage {
    payload: Rc<dyn ByteSource>,
    payload_start: u64,
    data_start: u64,
    block_size: u64,
    manifest: DeltaArchiveManifest,
}

impl StockPackage {
    pub(crate) fn open(package: Rc<dyn ByteSource>) -> Result<Self, PackageError> {
        let payload = PackageArchive::read(package)
            .and_then(|archive| archive.payload_entry())
            .map_err(PackageError::Archive)?
            .bytes;
        let payload_start = payload.range().start;
        let payload: Rc<dyn ByteSource> = Rc::new(payload);
        let metadata = PayloadMetadata::read(&*payload).map_err(PackageError::Metadata)?;
        let data_start = metadata.data_start();
        let manifest = metadata.manifest;
        let minor_version = manifest.minor_version();
        if minor_version != FULL_PAYLOAD_MINOR_VERSION {
            return Err(PackageError::Incremental { minor_version });
        }
        let block_size = u64::from(manifest.block_size());
        if block_size == 0 {
            return Err(PackageError::ZeroBlockSize);
        }
        Ok(Self {
            payload,
            payload_start,
            data_start,
            block_size,
            manifest,
        })
    }

    pub(crate) fn open_partition(&self, partition: &str) -> Result<OpenedPartition, PackageError> {
        let image = Rc::new(self.partition(partition)?);
        let piece_len = image.largest_operation_len();
        let files = PartitionFiles::open(partition, image.clone(), piece_len)?;
        Ok(OpenedPartition { image, files })
    }

    pub(crate) fn package_range(&self, payload_range: &Range<u64>) -> Range<u64> {
        self.payload_start + payload_range.start..self.payload_start + payload_range.end
    }

    fn partition(&self, partition: &str) -> Result<PartitionImage, PackageError> {
        let update = self
            .manifest
            .partitions
            .iter()
            .find(|update| update.partition_name == partition)
            .ok_or_else(|| PackageError::PartitionMissing {
                partition: partition.to_owned(),
            })?;
        PartitionImage::new(
            Rc::clone(&self.payload),
            self.data_start,
            self.block_size,
            update,
        )
    }
}
