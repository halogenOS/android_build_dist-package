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

/// The signed OTA package of a release: its facts and what a phone needs to write it again byte for
/// byte.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Package {
    /// The facts of the build installed by the package and the files of the package beside its
    /// payload.
    pub facts: PackageFacts,
    /// The operations of the payload for each written partition, in the order of the
    /// payload.
    pub partitions: BTreeMap<PartitionName, Vec<ChunkOperation>>,
    /// The CRC-32 of `payload.bin`, which the zip archive of the package lists.
    pub payload_crc32: u32,
    /// The signatures of the package.
    pub signatures: PackageSignatures,
    /// The SHA-256 of the package.
    pub sha256: Sha256Digest,
    /// The number of bytes of the package.
    pub size: u64,
    /// The uncompressed payload signed beside the package, listed from format 4 on.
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

/// An install operation of the payload of a package, by the facts of its data.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkOperation {
    /// How the operation stores its data.
    pub kind: ChunkOperationKind,
    /// The number of bytes of the data of the operation.
    pub size: u64,
    /// The SHA-256 of the data of the operation.
    pub sha256: Sha256Digest,
}

/// How an install operation of a package stores its data.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "tsify", derive(tsify::Tsify))]
#[serde(rename_all = "snake_case")]
pub enum ChunkOperationKind {
    /// The data is the blocks as they are.
    Replace,
    /// The data is the blocks compressed with bzip2.
    ReplaceBz,
    /// The data is the blocks compressed with xz.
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
    /// Whether the data is compressed.
    #[must_use]
    pub fn compresses(self) -> bool {
        match self {
            Self::Replace => false,
            Self::ReplaceBz | Self::ReplaceXz => true,
        }
    }
}

/// The facts of an OTA package that its metadata and its files beside the payload contain.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackageFacts {
    /// The facts of the build.
    pub build: BuildFacts,
    /// The layout of the super partition, none for a phone without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub super_partition: Option<SuperPartition>,
    /// The certificate of the key that signs the package, `META-INF/com/android/otacert`.
    pub ota_certificate: OtaCertificate,
    /// The bytes of `apex_info.pb`, none when the package does not have one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apex_info: Option<Base64Bytes>,
    /// The bytes of `care_map.pb`, none when the package does not have one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub care_map: Option<Base64Bytes>,
    /// The bytes of `pkmd.bin`, the public key of verified boot, none when the package does not
    /// have one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avb_public_key: Option<Base64Bytes>,
    /// The build facts of each partition that has its own build properties.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub partition_builds: BTreeMap<PartitionName, PartitionBuild>,
    /// The program that runs after the update of each partition that has one.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub postinstall: BTreeMap<PartitionName, Postinstall>,
}

/// The build facts of a partition that has its own build properties.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PartitionBuild {
    /// The device for which the partition is built.
    pub device: PropertyValue,
    /// The build fingerprint of the partition.
    pub fingerprint: PropertyValue,
    /// The build time of the partition.
    pub timestamp: BuildTime,
}

/// The program that runs after the update of a partition.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Postinstall {
    /// The path of the program in the partition, none for the default `postinst`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<ImagePath>,
    /// The type of file system with which the partition is mounted, none to try the known ones.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filesystem_type: Option<PropertyValue>,
    /// Whether a failure of the program is ignored.
    pub optional: bool,
}

/// The facts of the build installed by a package.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BuildFacts {
    /// The device, `ro.product.device`.
    pub device: PropertyValue,
    /// The build fingerprint, `ro.build.fingerprint`.
    pub fingerprint: PropertyValue,
    /// The incremental version, `ro.build.version.incremental`.
    pub incremental: PropertyValue,
    /// The SDK level, `ro.build.version.sdk`.
    pub sdk_level: u32,
    /// The security patch level, `ro.build.version.security_patch`.
    pub security_patch_level: PropertyValue,
    /// The build time, `ro.build.date.utc`.
    pub timestamp: BuildTime,
}

/// A build time in seconds since the Unix epoch, at most `i64::MAX`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(try_from = "u64", into = "u64")]
pub struct BuildTime(i64);

impl BuildTime {
    /// The seconds since the Unix epoch.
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

/// Why text is not a build time.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BuildTimeError {
    /// The text is not a number of seconds.
    NotNumber(ParseIntError),
    /// The build time is above `i64::MAX` seconds.
    TooLarge {
        /// The build time in seconds.
        seconds: u64,
    },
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

/// The layout of the super partition written by a package.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SuperPartition {
    /// The groups of dynamic partitions.
    pub groups: Vec<SuperGroup>,
    /// Whether `update_engine` writes the dynamic partitions as snapshots.
    pub snapshots: bool,
    /// The Virtual A/B Compression parameters and per-partition COW estimates of the payload, none
    /// when the payload sets none of them, listed from format 5 on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compression: Option<SnapshotCompression>,
}

/// The Virtual A/B Compression settings and per-partition COW estimates of a super partition.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotCompression {
    /// Whether `update_engine` may write snapshots with Virtual A/B Compression.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// The compression parameter forwarded to `libsnapshot`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compression_param: Option<String>,
    /// The major COW format version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cow_version: Option<u32>,
    /// Knobs that tune Virtual A/B Compression.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feature_set: Option<SnapshotCompressionFeatures>,
    /// The maximum number of bytes compressed at once during an update.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compression_factor: Option<u64>,
    /// Whether to disable ublk and use dm-user as the snapshot backend.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disable_ublk: Option<bool>,
    /// Per-partition COW size and operation count estimates for dynamic partitions.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub partitions: BTreeMap<PartitionName, CowEstimate>,
}

impl SnapshotCompression {
    /// Whether none of the Virtual A/B Compression fields or per-partition COW estimates are set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.enabled.is_none()
            && self.compression_param.is_none()
            && self.cow_version.is_none()
            && self.feature_set.is_none()
            && self.compression_factor.is_none()
            && self.disable_ublk.is_none()
            && self.partitions.is_empty()
    }
}

/// Knobs that tune Virtual A/B Compression in a payload manifest.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotCompressionFeatures {
    /// Whether compression runs on multiple threads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threaded: Option<bool>,
    /// Whether writes are batched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_writes: Option<bool>,
}

/// The COW size and operation count estimates of one dynamic partition in a payload manifest.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CowEstimate {
    /// Estimated size of the COW image in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cow_size: Option<u64>,
    /// Estimated maximum number of COW operations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_count_max: Option<u64>,
}

impl CowEstimate {
    /// Whether neither estimate is set.
    #[must_use]
    pub fn is_empty(self) -> bool {
        self.cow_size.is_none() && self.op_count_max.is_none()
    }
}

impl SuperPartition {
    /// Whether a group of the super partition has `partition`.
    #[must_use]
    pub fn contains(&self, partition: &PartitionName) -> bool {
        self.groups
            .iter()
            .any(|group| group.partitions.contains(partition))
    }
}

/// A group of dynamic partitions of the super partition.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SuperGroup {
    /// The name of the group.
    pub name: SuperGroupName,
    /// The largest number of bytes that the partitions of the group take together.
    pub size: u64,
    /// The partitions of the group.
    pub partitions: Vec<PartitionName>,
}

/// The signatures that make an OTA package signed.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackageSignatures {
    /// The signature of the metadata of the payload.
    pub metadata: Signature,
    /// The signature of the payload.
    pub payload: Signature,
    /// The signature of the whole package, which ends its zip comment.
    pub whole_file: Signature,
}
