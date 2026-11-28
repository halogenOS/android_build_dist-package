// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::io::Write;
use std::ops::Range;
use std::rc::Rc;

use byte_io::ByteSource;
use sha256::Sha256Digest;

use crate::{CopyFileError, OpenedPartition, PackageError, PartitionFile, StockPackage};

/// A regular file of a partition of a stock package, with the ranges of the package that contain
/// its bytes.
pub struct PackageFile {
    partition: String,
    file: PartitionFile,
    package_ranges: Vec<Range<u64>>,
}

impl PackageFile {
    /// The ranges of the package that contain the payload data of the bytes of the file.
    #[must_use]
    pub fn package_ranges(&self) -> &[Range<u64>] {
        &self.package_ranges
    }
}

/// A stock OTA package opened to find and copy the files of its partitions.
pub struct PackageFiles {
    package: StockPackage,
    partitions: BTreeMap<String, OpenedPartition>,
}

impl PackageFiles {
    /// Opens the stock OTA package `package`.
    ///
    /// # Errors
    ///
    /// Returns the [`PackageError`] for the first part of `package` that cannot be read or does
    /// not belong to a full stock OTA package. The function reads the zip archive,
    /// then the `payload.bin` entry, which the archive must store uncompressed, then the payload
    /// header and the manifest.
    pub fn open(package: Rc<dyn ByteSource>) -> Result<Self, PackageError> {
        Ok(Self {
            package: StockPackage::open(package)?,
            partitions: BTreeMap::new(),
        })
    }

    /// The file `path` of the partition `partition`, with the ranges of the package that contain
    /// the payload data of its bytes. A copy of the file reads those ranges and the bytes that this
    /// lookup read.
    ///
    /// # Errors
    ///
    /// Returns the [`PackageError`] of the image of `partition`, of its filesystem or of the
    /// layout of the file when the function cannot read them, and [`PackageError::FileMissing`]
    /// when the filesystem does not have a regular file `path`.
    pub fn find_file(&mut self, partition: &str, path: &str) -> Result<PackageFile, PackageError> {
        let opened = self.partition(partition)?;
        let file = opened.files.find_file(path)?;
        let payload_ranges = opened.image.data_ranges(opened.files.image_ranges(&file)?);
        Ok(PackageFile {
            partition: partition.to_owned(),
            file,
            package_ranges: payload_ranges
                .iter()
                .map(|range| self.package.package_range(range))
                .collect(),
        })
    }

    /// Writes `file` to `sink` and returns the number of bytes written.
    ///
    /// # Errors
    ///
    /// Returns the error of
    /// [`PartitionFiles::copy_found_file`](crate::PartitionFiles::copy_found_file), and `sink` may
    /// then already contain part or all of the file.
    pub fn copy_found_file(
        &mut self,
        file: &PackageFile,
        sha256: Sha256Digest,
        sink: &mut dyn Write,
    ) -> Result<u64, CopyFileError> {
        self.partition(&file.partition)?
            .files
            .copy_found_file(&file.file, sha256, sink)
    }

    fn partition(&mut self, partition: &str) -> Result<&mut OpenedPartition, PackageError> {
        Ok(match self.partitions.entry(partition.to_owned()) {
            Entry::Occupied(opened) => opened.into_mut(),
            Entry::Vacant(entry) => entry.insert(self.package.open_partition(partition)?),
        })
    }
}
