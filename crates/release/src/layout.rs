// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::path::{Path, PathBuf};

use sha256::Sha256Digest;

use crate::PartitionName;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReleaseFile<'a> {
    Manifest,
    Sbom,
    FreeBytes(&'a PartitionName),
    Image(&'a PartitionName),
    SuperEmpty,
    Delta(&'a Sha256Digest),
    PayloadMetadata,
}

impl ReleaseFile<'_> {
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

    #[must_use]
    pub fn path_in(&self, folder: &Path) -> PathBuf {
        folder.join(self.name())
    }
}
