// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::num::ParseIntError;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use sha256::Sha256Digest;
use update_metadata::ReplaceKind;

use crate::{
    Base64Bytes, ImagePath, OtaCertificate, PartitionName, PropertyValue, Signature,
    SuperGroupName, WrittenImage,
};

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Package {
    pub facts: PackageFacts,
    pub partitions: BTreeMap<PartitionName, Vec<ChunkOperation>>,
    pub payload_crc32: u32,
    pub signatures: PackageSignatures,
    pub sha256: Sha256Digest,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uncompressed_payload: Option<UncompressedPayload>,
}

/// The signing run signs a payload beside the OTA package. Its operations contain the bytes of the
/// images as they are. `ReleaseFile::PayloadMetadata` is the file with the bytes before the
/// operation data. The operation data follows in the order of the manifest, and `signatures` ends
/// the payload.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UncompressedPayload {
    /// The SHA-256 and size of `ReleaseFile::PayloadMetadata`, the download check of that file.
    /// It is not `METADATA_HASH` of `update_engine`. The resume id does not use it.
    pub metadata_file: WrittenImage,
    /// The length of the payload header and the manifest, `METADATA_SIZE` of `update_engine`.
    pub metadata_size: u64,
    /// The signatures message that ends the payload, over every byte before it except the
    /// metadata signature.
    pub signatures: Base64Bytes,
    /// The SHA-256 of the whole payload. `update_engine` expects it in base64 as `FILE_HASH`.
    pub sha256: Sha256Digest,
    /// `FILE_SIZE` of `update_engine`.
    pub size: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkOperation {
    pub kind: ChunkOperationKind,
    pub size: u64,
    pub sha256: Sha256Digest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "tsify", derive(tsify::Tsify))]
#[serde(rename_all = "snake_case")]
pub enum ChunkOperationKind {
    Replace,
    ReplaceBz,
    ReplaceXz,
}

impl From<ReplaceKind> for ChunkOperationKind {
    fn from(kind: ReplaceKind) -> Self {
        match kind {
            ReplaceKind::Replace => Self::Replace,
            ReplaceKind::ReplaceBz => Self::ReplaceBz,
            ReplaceKind::ReplaceXz => Self::ReplaceXz,
        }
    }
}

impl From<ChunkOperationKind> for ReplaceKind {
    fn from(kind: ChunkOperationKind) -> Self {
        match kind {
            ChunkOperationKind::Replace => Self::Replace,
            ChunkOperationKind::ReplaceBz => Self::ReplaceBz,
            ChunkOperationKind::ReplaceXz => Self::ReplaceXz,
        }
    }
}

impl ChunkOperationKind {
    #[must_use]
    pub fn compresses(self) -> bool {
        match self {
            Self::Replace => false,
            Self::ReplaceBz | Self::ReplaceXz => true,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackageFacts {
    pub build: BuildFacts,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub super_partition: Option<SuperPartition>,
    pub ota_certificate: OtaCertificate,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apex_info: Option<Base64Bytes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub care_map: Option<Base64Bytes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avb_public_key: Option<Base64Bytes>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub partition_builds: BTreeMap<PartitionName, PartitionBuild>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub postinstall: BTreeMap<PartitionName, Postinstall>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PartitionBuild {
    pub device: PropertyValue,
    pub fingerprint: PropertyValue,
    pub timestamp: BuildTime,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Postinstall {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<ImagePath>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filesystem_type: Option<PropertyValue>,
    pub optional: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BuildFacts {
    pub device: PropertyValue,
    pub fingerprint: PropertyValue,
    pub incremental: PropertyValue,
    pub sdk_level: u32,
    pub security_patch_level: PropertyValue,
    pub timestamp: BuildTime,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(try_from = "u64", into = "u64")]
pub struct BuildTime(i64);

impl BuildTime {
    #[must_use]
    pub fn seconds(self) -> i64 {
        self.0
    }
}

impl TryFrom<u64> for BuildTime {
    type Error = BuildTimeError;

    fn try_from(seconds: u64) -> Result<Self, Self::Error> {
        i64::try_from(seconds)
            .map(Self)
            .map_err(|_| BuildTimeError::TooLarge { seconds })
    }
}

impl From<BuildTime> for u64 {
    fn from(time: BuildTime) -> Self {
        time.0.unsigned_abs()
    }
}

impl FromStr for BuildTime {
    type Err = BuildTimeError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        text.parse::<u64>()
            .map_err(BuildTimeError::NotNumber)?
            .try_into()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BuildTimeError {
    NotNumber(ParseIntError),
    TooLarge { seconds: u64 },
}

impl fmt::Display for BuildTimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotNumber(source) => write!(f, "the build time is not a number: {source}"),
            Self::TooLarge { seconds } => write!(
                f,
                "the build time {seconds} does not fit the 63 bits of a signed 64-bit number"
            ),
        }
    }
}

impl Error for BuildTimeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::NotNumber(source) => Some(source),
            Self::TooLarge { .. } => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SuperPartition {
    pub groups: Vec<SuperGroup>,
    pub snapshots: bool,
}

impl SuperPartition {
    #[must_use]
    pub fn contains(&self, partition: &PartitionName) -> bool {
        self.groups
            .iter()
            .any(|group| group.partitions.contains(partition))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SuperGroup {
    pub name: SuperGroupName,
    pub size: u64,
    pub partitions: Vec<PartitionName>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackageSignatures {
    pub metadata: Signature,
    pub payload: Signature,
    pub whole_file: Signature,
}
