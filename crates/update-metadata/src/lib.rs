// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

//! The payload of an Android OTA package: its header and the messages of its manifest, with the
//! fields read and written by this project, as `system/update_engine/update_metadata.proto`
//! defines them.

#![forbid(unsafe_code)]

mod header;
mod metadata;
mod replace_kind;

pub use header::{FULL_PAYLOAD_MINOR_VERSION, HeaderError, PayloadHeader};
pub use metadata::{MetadataReadError, PayloadMetadata};
pub use replace_kind::ReplaceKind;

/// The name of the zip entry of an OTA package that contains its payload.
pub const PAYLOAD_ENTRY: &str = "payload.bin";

/// A run of blocks of a partition.
#[derive(Clone, Copy, PartialEq, ::prost::Message)]
pub struct Extent {
    /// The first block of the run.
    #[prost(uint64, optional, tag = "1")]
    pub start_block: Option<u64>,
    /// The number of blocks of the run.
    #[prost(uint64, optional, tag = "2")]
    pub num_blocks: Option<u64>,
}

/// The signatures of a payload or of its metadata, one for each signing key.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Signatures {
    /// The signatures, of which a client checks the one whose key it has.
    #[prost(message, repeated, tag = "1")]
    pub signatures: Vec<signatures::Signature>,
}

/// The messages inside [`Signatures`].
pub mod signatures {
    /// One signature of a payload or of its metadata.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct Signature {
        /// The signature, padded to the longest signature of its key.
        #[prost(bytes = "vec", optional, tag = "2")]
        pub data: Option<Vec<u8>>,
        /// The number of bytes of the signature without its padding.
        #[prost(fixed32, optional, tag = "3")]
        pub unpadded_signature_size: Option<u32>,
    }
}

/// The size and hash of a partition image.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct PartitionInfo {
    /// The number of bytes of the image.
    #[prost(uint64, optional, tag = "1")]
    pub size: Option<u64>,
    /// The SHA-256 of the image.
    #[prost(bytes = "vec", optional, tag = "2")]
    pub hash: Option<Vec<u8>>,
}

/// One step that writes blocks of a partition.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct InstallOperation {
    /// The kind of the operation, an [`install_operation::Type`].
    #[prost(enumeration = "install_operation::Type", required, tag = "1")]
    pub r#type: i32,
    /// The offset of the data of the operation from the start of the data of the payload.
    #[prost(uint64, optional, tag = "2")]
    pub data_offset: Option<u64>,
    /// The number of bytes of the data of the operation.
    #[prost(uint64, optional, tag = "3")]
    pub data_length: Option<u64>,
    /// The blocks written by the operation, in order.
    #[prost(message, repeated, tag = "6")]
    pub dst_extents: Vec<Extent>,
    /// The SHA-256 of the data of the operation, empty when the operation does not have data.
    #[prost(bytes = "vec", optional, tag = "8")]
    pub data_sha256_hash: Option<Vec<u8>>,
}

/// The kinds of [`InstallOperation`].
pub mod install_operation {
    /// How an install operation makes its blocks.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
    #[repr(i32)]
    pub enum Type {
        /// Writes its data as it is.
        Replace = 0,
        /// Writes its data decompressed with bzip2.
        ReplaceBz = 1,
        /// Moves blocks of the partition, a kind dropped by `update_engine`.
        Move = 2,
        /// Applies a bsdiff of its data in place, a kind dropped by `update_engine`.
        Bsdiff = 3,
        /// Copies blocks of the source partition.
        SourceCopy = 4,
        /// Applies a bsdiff of its data to blocks of the source partition.
        SourceBsdiff = 5,
        /// Writes zeros.
        Zero = 6,
        /// Discards the blocks, which then read as undefined.
        Discard = 7,
        /// Writes its data decompressed with xz.
        ReplaceXz = 8,
        /// Applies a puffdiff of its data to blocks of the source partition.
        Puffdiff = 9,
        /// Applies a bsdiff compressed with brotli to blocks of the source partition.
        BrotliBsdiff = 10,
        /// Applies a Zucchini patch to blocks of the source partition.
        Zucchini = 11,
        /// Applies a bsdiff to the LZ4 blocks of the source partition, decompressed.
        Lz4diffBsdiff = 12,
        /// Applies a puffdiff to the LZ4 blocks of the source partition, decompressed.
        Lz4diffPuffdiff = 13,
        /// Writes its data decompressed with Zstandard.
        ReplaceZstd = 14,
    }
}

/// The update of one partition.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct PartitionUpdate {
    /// The name of the partition, without a slot suffix.
    #[prost(string, required, tag = "1")]
    pub partition_name: String,
    /// Whether the partition has a program that runs after the update to finish it.
    #[prost(bool, optional, tag = "2")]
    pub run_postinstall: Option<bool>,
    /// The path of the program that runs after the update, from the root of the file system of the
    /// partition.
    #[prost(string, optional, tag = "3")]
    pub postinstall_path: Option<String>,
    /// The type of file system with which the partition is mounted to run the program after the
    /// update.
    #[prost(string, optional, tag = "4")]
    pub filesystem_type: Option<String>,
    /// The size and hash of the partition after the update.
    #[prost(message, optional, tag = "7")]
    pub new_partition_info: Option<PartitionInfo>,
    /// The operations that write the partition, whose data lies in the payload in their order.
    #[prost(message, repeated, tag = "8")]
    pub operations: Vec<InstallOperation>,
    /// Whether a failure of the program after the update is ignored.
    #[prost(bool, optional, tag = "9")]
    pub postinstall_optional: Option<bool>,
    /// The version of the partition, for most partitions its build time, which `update_engine`
    /// compares so that a downgrade fails.
    #[prost(string, optional, tag = "17")]
    pub version: Option<String>,
    /// The estimated size of the COW image in bytes, used as a hint by `libsnapshot`.
    #[prost(uint64, optional, tag = "19")]
    pub estimate_cow_size: Option<u64>,
    /// The estimated maximum number of COW operations written by the COW writer.
    #[prost(uint64, optional, tag = "20")]
    pub estimate_op_count_max: Option<u64>,
}

/// A group of dynamic partitions in the super partition.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct DynamicPartitionGroup {
    /// The name of the group.
    #[prost(string, required, tag = "1")]
    pub name: String,
    /// The largest number of bytes that all partitions of the group take together.
    #[prost(uint64, optional, tag = "2")]
    pub size: Option<u64>,
    /// The names of the partitions of the group.
    #[prost(string, repeated, tag = "3")]
    pub partition_names: Vec<String>,
}

/// Knobs that tune Virtual A/B Compression.
#[derive(Clone, Copy, PartialEq, ::prost::Message)]
pub struct VabcFeatureSet {
    /// Whether compression runs on multiple threads.
    #[prost(bool, optional, tag = "1")]
    pub threaded: Option<bool>,
    /// Whether writes are batched.
    #[prost(bool, optional, tag = "2")]
    pub batch_writes: Option<bool>,
}

/// The groups of the dynamic partitions that the update writes.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct DynamicPartitionMetadata {
    /// The groups written by the update. A group of the phone that is not listed is left as it is.
    #[prost(message, repeated, tag = "1")]
    pub groups: Vec<DynamicPartitionGroup>,
    /// Whether `update_engine` writes dynamic partitions as snapshots.
    #[prost(bool, optional, tag = "2")]
    pub snapshot_enabled: Option<bool>,
    /// Whether `update_engine` may write snapshots with Virtual A/B Compression.
    #[prost(bool, optional, tag = "3")]
    pub vabc_enabled: Option<bool>,
    /// The compression parameter forwarded to `libsnapshot` for Virtual A/B Compression.
    #[prost(string, optional, tag = "4")]
    pub vabc_compression_param: Option<String>,
    /// The major COW format version used for Virtual A/B Compression.
    #[prost(uint32, optional, tag = "5")]
    pub cow_version: Option<u32>,
    /// Knobs that tune Virtual A/B Compression.
    #[prost(message, optional, tag = "6")]
    pub vabc_feature_set: Option<VabcFeatureSet>,
    /// The maximum number of bytes compressed at once during an update.
    #[prost(uint64, optional, tag = "7")]
    pub compression_factor: Option<u64>,
    /// Whether to disable ublk and use dm-user as the snapshot backend.
    #[prost(bool, optional, tag = "8")]
    pub disable_ublk: Option<bool>,
}

/// An APEX package of the update.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ApexInfo {
    /// The name of the package.
    #[prost(string, optional, tag = "1")]
    pub package_name: Option<String>,
    /// The version of the package.
    #[prost(int64, optional, tag = "2")]
    pub version: Option<i64>,
    /// Whether the package is stored compressed.
    #[prost(bool, optional, tag = "3")]
    pub is_compressed: Option<bool>,
    /// The number of bytes of the package once it is decompressed.
    #[prost(int64, optional, tag = "4")]
    pub decompressed_size: Option<i64>,
}

/// The APEX packages of an update.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ApexMetadata {
    /// The packages.
    #[prost(message, repeated, tag = "1")]
    pub apex_info: Vec<ApexInfo>,
}

/// The manifest of a payload: the updates of its partitions and the facts of the update as a whole.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct DeltaArchiveManifest {
    /// The number of bytes of a block, 4096 when it is not set.
    #[prost(uint32, optional, default = "4096", tag = "3")]
    pub block_size: Option<u32>,
    /// The offset of the signatures of the payload from the start of its data.
    #[prost(uint64, optional, tag = "4")]
    pub signatures_offset: Option<u64>,
    /// The number of bytes of the signatures of the payload.
    #[prost(uint64, optional, tag = "5")]
    pub signatures_size: Option<u64>,
    /// The minor version of the payload: 0 for a full payload, which writes every partition from
    /// its data.
    #[prost(uint32, optional, default = "0", tag = "12")]
    pub minor_version: Option<u32>,
    /// The updates of the partitions, in the order in which `update_engine` writes them.
    #[prost(message, repeated, tag = "13")]
    pub partitions: Vec<PartitionUpdate>,
    /// The latest build time of the system on the phone that may install the payload, so that the
    /// install of an older build fails.
    #[prost(int64, optional, tag = "14")]
    pub max_timestamp: Option<i64>,
    /// The groups of the dynamic partitions that the update writes.
    #[prost(message, optional, tag = "15")]
    pub dynamic_partition_metadata: Option<DynamicPartitionMetadata>,
    /// The APEX packages of the update.
    #[prost(message, repeated, tag = "17")]
    pub apex_info: Vec<ApexInfo>,
    /// The security patch level of the update, written as YYYY-MM-DD.
    #[prost(string, optional, tag = "18")]
    pub security_patch_level: Option<String>,
}

#[cfg(test)]
mod tests {
    use prost::Message;

    use crate::{
        DeltaArchiveManifest, DynamicPartitionGroup, DynamicPartitionMetadata, PartitionUpdate,
        VabcFeatureSet,
    };

    #[test]
    fn non_vabc_dynamic_partition_metadata_encodes_only_groups_and_snapshot_enabled() {
        let metadata = DynamicPartitionMetadata {
            groups: vec![DynamicPartitionGroup {
                name: "main".to_owned(),
                size: Some(4096),
                partition_names: vec!["system".to_owned()],
            }],
            snapshot_enabled: Some(true),
            ..DynamicPartitionMetadata::default()
        };
        let encoded = metadata.encode_to_vec();
        let expected_group = metadata.groups[0].encode_to_vec();
        let mut expected = vec![0x0a, u8::try_from(expected_group.len()).unwrap()];
        expected.extend_from_slice(&expected_group);
        expected.extend_from_slice(&[0x10, 0x01]);
        assert_eq!(encoded, expected);
        assert_eq!(
            DynamicPartitionMetadata::decode(encoded.as_slice()).unwrap(),
            metadata
        );
    }

    #[test]
    fn vabc_manifest_fields_roundtrip_with_proto_tags() {
        let manifest = DeltaArchiveManifest {
            partitions: vec![
                PartitionUpdate {
                    partition_name: "boot".to_owned(),
                    ..PartitionUpdate::default()
                },
                PartitionUpdate {
                    partition_name: "system".to_owned(),
                    estimate_cow_size: Some(529_040_532),
                    estimate_op_count_max: Some(4096),
                    ..PartitionUpdate::default()
                },
            ],
            dynamic_partition_metadata: Some(DynamicPartitionMetadata {
                groups: vec![DynamicPartitionGroup {
                    name: "qti_dynamic_partitions".to_owned(),
                    size: Some(7_512_998_464),
                    partition_names: vec!["system".to_owned()],
                }],
                snapshot_enabled: Some(true),
                vabc_enabled: Some(true),
                vabc_compression_param: Some("gz".to_owned()),
                cow_version: Some(3),
                vabc_feature_set: Some(VabcFeatureSet {
                    threaded: Some(true),
                    batch_writes: Some(false),
                }),
                compression_factor: Some(4096),
                disable_ublk: Some(true),
            }),
            ..DeltaArchiveManifest::default()
        };

        let encoded = manifest.encode_to_vec();
        let decoded = DeltaArchiveManifest::decode(encoded.as_slice()).unwrap();
        assert_eq!(decoded, manifest);
    }
}
