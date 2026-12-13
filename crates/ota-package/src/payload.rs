// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::BTreeMap;
use std::rc::Rc;

use byte_io::{ByteSource, clamp_len, to_len, u64_from_u32};
use prost::Message;
use release::{
    ChunkOperation, ChunkOperationKind, PackageFacts, PartitionName, Postinstall, SuperPartition,
};
use sha256::Sha256Digest;
use update_metadata::signatures::Signature;
use update_metadata::{
    ApexMetadata, DeltaArchiveManifest, DynamicPartitionGroup, DynamicPartitionMetadata, Extent,
    FULL_PAYLOAD_MINOR_VERSION, InstallOperation, PartitionInfo, PartitionUpdate, PayloadHeader,
    ReplaceKind, Signatures, VabcFeatureSet,
};

use crate::operation::operation_data;
use crate::{OperationDataDifference, PackageError};

const BLOCK_SIZE: u32 = 4096;
const BLOCK_LEN: u64 = u64_from_u32(BLOCK_SIZE);
const CHUNK_LEN: usize = 2 * 1024 * 1024;

/// A payload image as the release lists it.
pub struct PayloadImage {
    /// The partition written by the image.
    pub partition: PartitionName,
    /// The length of the image in bytes.
    pub size: u64,
    /// The SHA-256 digest of the image.
    pub sha256: Sha256Digest,
}

/// A payload image together with the source of its bytes.
pub struct PayloadImageSource {
    /// The image.
    pub image: PayloadImage,
    /// The bytes of the image.
    pub source: Rc<dyn ByteSource>,
}

/// The chunk operations of each payload image, in the order of the images.
pub struct PayloadOperations<'a> {
    partitions: Vec<PartitionOperations<'a>>,
}

/// The payload image of one partition with the chunk operations listed for it.
pub struct PartitionOperations<'a> {
    image: PayloadImage,
    operations: &'a [ChunkOperation],
}

impl<'a> PayloadOperations<'a> {
    /// The operations of the payload images `images`, as `listed` lists them by partition.
    ///
    /// # Errors
    ///
    /// Fails when an image is not a whole number of blocks, or when the operations listed for its
    /// partition do not match the number of its chunks.
    pub fn new(
        images: Vec<PayloadImage>,
        listed: &'a BTreeMap<PartitionName, Vec<ChunkOperation>>,
    ) -> Result<Self, PackageError> {
        let partitions = images
            .into_iter()
            .map(|image| {
                let size = image.size;
                if size % BLOCK_LEN != 0 {
                    return Err(PackageError::NotWholeBlocks {
                        partition: image.partition,
                        size,
                    });
                }
                let operations = listed.get(&image.partition).map_or(&[][..], Vec::as_slice);
                let chunks = chunks(size).count();
                if operations.len() != chunks {
                    return Err(PackageError::OperationCount {
                        partition: image.partition,
                        listed: operations.len(),
                        chunks,
                    });
                }
                Ok(PartitionOperations { image, operations })
            })
            .collect::<Result<_, _>>()?;
        Ok(Self { partitions })
    }

    /// The operations of each image, in the order of the images.
    pub fn partitions(&self) -> impl Iterator<Item = &PartitionOperations<'a>> {
        self.partitions.iter()
    }

    fn data_len(&self) -> u64 {
        self.partitions
            .iter()
            .flat_map(|partition| partition.operations)
            .map(|operation| operation.size)
            .sum()
    }
}

impl PartitionOperations<'_> {
    /// The partition written by the image.
    #[must_use]
    pub fn partition(&self) -> &PartitionName {
        &self.image.partition
    }

    /// The chunks of the image, read from `source`, which contains the bytes of the image.
    ///
    /// # Errors
    ///
    /// Fails before any read when `source` has another length than the image.
    pub fn chunks<'s>(
        &'s self,
        source: &'s dyn ByteSource,
    ) -> Result<impl Iterator<Item = Result<PayloadChunk<'s>, PackageError>>, PackageError> {
        let image = &self.image;
        if source.len() != image.size {
            return Err(PackageError::SizeDiffers {
                partition: image.partition.clone(),
                listed: image.size,
                found: source.len(),
            });
        }
        Ok(chunks(image.size).zip(self.operations).enumerate().map(
            move |(index, ((start, len), operation))| {
                let mut bytes = vec![0; len];
                source
                    .read_at(start, &mut bytes)
                    .map_err(|source| PackageError::Read {
                        partition: image.partition.clone(),
                        source,
                    })?;
                Ok(PayloadChunk {
                    listed: ListedChunk {
                        partition: &image.partition,
                        index,
                        operation,
                    },
                    bytes,
                })
            },
        ))
    }
}

/// A chunk of a payload image together with the operation listed for it.
#[derive(Clone, Copy)]
pub struct ListedChunk<'a> {
    partition: &'a PartitionName,
    index: usize,
    operation: &'a ChunkOperation,
}

impl ListedChunk<'_> {
    /// The kind of the operation listed for the chunk.
    #[must_use]
    pub fn kind(self) -> ChunkOperationKind {
        self.operation.kind
    }

    pub(crate) fn check(self, data: &[u8]) -> Result<(), PackageError> {
        let found_sha256 = Sha256Digest::of(data);
        let found_size = to_len(data.len());
        if (found_sha256, found_size) == (self.operation.sha256, self.operation.size) {
            return Ok(());
        }
        Err(PackageError::OperationData(Box::new(
            OperationDataDifference {
                partition: self.partition.clone(),
                index: self.index,
                listed: *self.operation,
                found_size,
                found_sha256,
            },
        )))
    }
}

/// The bytes of a chunk of a payload image, with the operation listed for it.
pub struct PayloadChunk<'a> {
    /// The chunk and the operation listed for it.
    pub listed: ListedChunk<'a>,
    /// The bytes of the chunk as read from the image, before its operation compresses them.
    pub bytes: Vec<u8>,
}

impl PayloadChunk<'_> {
    pub(crate) fn into_checked_operation_data(self) -> Result<Vec<u8>, PackageError> {
        let data = operation_data(self.listed.kind(), self.bytes).map_err(|source| {
            PackageError::Compress {
                partition: self.listed.partition.clone(),
                index: self.listed.index,
                source,
            }
        })?;
        self.listed.check(&data)?;
        Ok(data)
    }
}

fn chunks(size: u64) -> impl Iterator<Item = (u64, usize)> {
    (0..size)
        .step_by(CHUNK_LEN)
        .map(move |start| (start, clamp_len(size - start, CHUNK_LEN)))
}

pub(crate) struct Payload {
    metadata: Vec<u8>,
    data_len: u64,
    signature_len: u32,
}

/// The bytes of a payload around its operation data.
pub struct PayloadFraming {
    pub(crate) head: Vec<u8>,
    pub(crate) tail: Vec<u8>,
    pub(crate) size: u64,
    metadata_len: usize,
}

impl PayloadFraming {
    /// The payload header, the manifest and the metadata signature: the bytes before the
    /// operation data.
    #[must_use]
    pub fn head(&self) -> &[u8] {
        &self.head
    }

    /// The payload header and the manifest, which the metadata signature signs.
    #[must_use]
    pub fn header_and_manifest(&self) -> &[u8] {
        &self.head[..self.metadata_len]
    }

    /// The signatures message of the payload: the bytes after the operation data.
    #[must_use]
    pub fn tail(&self) -> &[u8] {
        &self.tail
    }
}

impl Payload {
    pub(crate) fn framing_for(
        facts: &PackageFacts,
        operations: &PayloadOperations<'_>,
        metadata_signature: &[u8],
        payload_signature: &[u8],
    ) -> Result<PayloadFraming, PackageError> {
        Self::new(facts, operations, payload_signature.len())?
            .framing(metadata_signature, payload_signature)
    }

    fn new(
        facts: &PackageFacts,
        operations: &PayloadOperations<'_>,
        signature_len: usize,
    ) -> Result<Self, PackageError> {
        let too_large = || PackageError::SignatureLenTooLarge { len: signature_len };
        let unpadded_len = u32::try_from(signature_len).map_err(|_| too_large())?;
        let message_len =
            u32::try_from(signatures_message(&vec![0; signature_len], unpadded_len).encoded_len())
                .map_err(|_| too_large())?;
        let data_len = operations.data_len();
        let manifest = manifest(facts, operations, u64::from(message_len))?.encode_to_vec();
        let header = PayloadHeader {
            manifest_len: to_len(manifest.len()),
            metadata_signature_len: message_len,
        };
        let metadata = [header.to_bytes().as_slice(), &manifest].concat();
        Ok(Self {
            metadata,
            data_len,
            signature_len: unpadded_len,
        })
    }

    fn framing(
        &self,
        metadata_signature: &[u8],
        payload_signature: &[u8],
    ) -> Result<PayloadFraming, PackageError> {
        for signature in [metadata_signature, payload_signature] {
            if u32::try_from(signature.len()) != Ok(self.signature_len) {
                return Err(PackageError::SignatureLength {
                    expected: self.signature_len,
                    found: signature.len(),
                });
            }
        }
        let head = [
            self.metadata.as_slice(),
            &signatures_message(metadata_signature, self.signature_len).encode_to_vec(),
        ]
        .concat();
        let tail = signatures_message(payload_signature, self.signature_len).encode_to_vec();
        Ok(PayloadFraming {
            size: to_len(head.len()) + self.data_len + to_len(tail.len()),
            head,
            tail,
            metadata_len: self.metadata.len(),
        })
    }
}

fn signatures_message(signature: &[u8], signature_len: u32) -> Signatures {
    Signatures {
        signatures: vec![Signature {
            data: Some(signature.to_vec()),
            unpadded_signature_size: Some(signature_len),
        }],
    }
}

fn manifest(
    facts: &PackageFacts,
    operations: &PayloadOperations<'_>,
    signatures_len: u64,
) -> Result<DeltaArchiveManifest, PackageError> {
    let apex_info = facts
        .apex_info
        .as_ref()
        .map(|bytes| ApexMetadata::decode(bytes.as_bytes()))
        .transpose()
        .map_err(PackageError::ApexInfo)?
        .map(|metadata| metadata.apex_info)
        .unwrap_or_default();
    let partitions = operations
        .partitions
        .iter()
        .scan(0, |data_offset, partition| {
            let update = partition_update(partition, *data_offset, facts);
            *data_offset += partition
                .operations
                .iter()
                .map(|operation| operation.size)
                .sum::<u64>();
            Some(update)
        })
        .collect();
    Ok(DeltaArchiveManifest {
        block_size: Some(BLOCK_SIZE),
        signatures_offset: Some(operations.data_len()),
        signatures_size: Some(signatures_len),
        minor_version: Some(FULL_PAYLOAD_MINOR_VERSION),
        partitions,
        max_timestamp: Some(facts.build.timestamp.seconds()),
        dynamic_partition_metadata: facts
            .super_partition
            .as_ref()
            .map(dynamic_partition_metadata),
        apex_info,
        security_patch_level: Some(facts.build.security_patch_level.as_str().to_owned()),
    })
}

fn partition_update(
    partition: &PartitionOperations<'_>,
    data_offset: u64,
    facts: &PackageFacts,
) -> PartitionUpdate {
    let image = &partition.image;
    let name = &image.partition;
    let operations = chunks(image.size)
        .zip(partition.operations)
        .scan(data_offset, |offset, ((start, len), operation)| {
            let len = to_len(len);
            let install = InstallOperation {
                r#type: ReplaceKind::from(operation.kind).operation_type().into(),
                data_offset: Some(*offset),
                data_length: Some(operation.size),
                dst_extents: vec![Extent {
                    start_block: Some(start / BLOCK_LEN),
                    num_blocks: Some(len / BLOCK_LEN),
                }],
                data_sha256_hash: Some(operation.sha256.as_bytes().to_vec()),
            };
            *offset += operation.size;
            Some(install)
        })
        .collect();
    let cow = facts
        .super_partition
        .as_ref()
        .and_then(|super_partition| super_partition.compression.as_ref())
        .and_then(|compression| compression.partitions.get(name));
    PartitionUpdate {
        partition_name: name.as_str().to_owned(),
        new_partition_info: Some(PartitionInfo {
            size: Some(image.size),
            hash: Some(image.sha256.as_bytes().to_vec()),
        }),
        operations,
        version: facts
            .partition_builds
            .get(name)
            .map(|build| build.timestamp.seconds().to_string()),
        estimate_cow_size: cow.and_then(|estimate| estimate.cow_size),
        estimate_op_count_max: cow.and_then(|estimate| estimate.op_count_max),
        ..facts
            .postinstall
            .get(name)
            .map(postinstall_update)
            .unwrap_or_default()
    }
}

fn postinstall_update(postinstall: &Postinstall) -> PartitionUpdate {
    PartitionUpdate {
        run_postinstall: Some(true),
        postinstall_path: postinstall.path.as_ref().map(ToString::to_string),
        filesystem_type: postinstall
            .filesystem_type
            .as_ref()
            .map(ToString::to_string),
        postinstall_optional: Some(postinstall.optional),
        ..PartitionUpdate::default()
    }
}

fn dynamic_partition_metadata(super_partition: &SuperPartition) -> DynamicPartitionMetadata {
    let groups = super_partition
        .groups
        .iter()
        .map(|group| DynamicPartitionGroup {
            name: group.name.as_str().to_owned(),
            size: Some(group.size),
            partition_names: group
                .partitions
                .iter()
                .map(|partition| partition.as_str().to_owned())
                .collect(),
        })
        .collect();
    let compression = super_partition.compression.as_ref();
    DynamicPartitionMetadata {
        groups,
        snapshot_enabled: Some(super_partition.snapshots),
        vabc_enabled: compression.and_then(|compression| compression.enabled),
        vabc_compression_param: compression
            .and_then(|compression| compression.compression_param.clone()),
        cow_version: compression.and_then(|compression| compression.cow_version),
        vabc_feature_set: compression
            .and_then(|compression| compression.feature_set)
            .map(|features| VabcFeatureSet {
                threaded: features.threaded,
                batch_writes: features.batch_writes,
            }),
        compression_factor: compression.and_then(|compression| compression.compression_factor),
        disable_ublk: compression.and_then(|compression| compression.disable_ublk),
    }
}
