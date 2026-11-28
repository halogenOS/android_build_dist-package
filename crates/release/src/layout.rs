// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::path::{Path, PathBuf};

use sha256::Sha256Digest;

use crate::PartitionName;

/// A file published by a release in its folder, beside or as its manifest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReleaseFile<'a> {
    /// The manifest of the release.
    Manifest,
    /// The software bill of materials of the release.
    Sbom,
    /// The free bytes of the built image of a partition.
    FreeBytes(&'a PartitionName),
    /// The image of a partition, published whole.
    Image(&'a PartitionName),
    /// The layout of the super partition without its partitions, which fastboot writes.
    SuperEmpty,
    /// The delta file of an edit, named by its SHA-256.
    Delta(&'a Sha256Digest),
    /// The metadata file of the uncompressed payload.
    PayloadMetadata,
}

impl ReleaseFile<'_> {
    /// The file name of the file in the folder of the release.
    #[must_use]
    pub fn name(&self) -> String {
        match self {
            Self::Manifest => "manifest.json".to_owned(),
            Self::Sbom => "sbom.json".to_owned(),
            Self::FreeBytes(partition) => format!("free-bytes-{partition}.img"),
            Self::Image(partition) => format!("{partition}.img"),
            Self::SuperEmpty => "super_empty.img".to_owned(),
            Self::Delta(sha256) => format!("delta-{sha256}.json"),
            Self::PayloadMetadata => "payload_metadata.bin".to_owned(),
        }
    }

    /// The path of the file in the release folder `folder`.
    #[must_use]
    pub fn path_in(&self, folder: &Path) -> PathBuf {
        folder.join(self.name())
    }
}
