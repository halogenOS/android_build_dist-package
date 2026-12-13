// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::str::FromStr;

use byte_io::{ByteSource, SourceError};
use prost::Message;
use release::{
    ChunkOperation, ChunkOperationKind, CowEstimate, InvalidText, PartitionName, Signature,
    SnapshotCompression, SnapshotCompressionFeatures,
};
use sha256::Sha256Digest;
use update_metadata::install_operation::Type;
use update_metadata::{
    DeltaArchiveManifest, MetadataReadError, PartitionUpdate, PayloadMetadata, ReplaceKind,
    Signatures,
};

use crate::package::{FOOTER_LEN, FOOTER_MARK};

/// The whole-file signature in the zip comment `comment` of a signed OTA package.
///
/// # Errors
///
/// Fails when the footer at the end of `comment` is malformed or points outside the comment, or
/// when the bytes it points to are not a signature.
pub fn comment_signature(comment: &[u8]) -> Result<Signature, SignedReadError> {
    let malformed = || SignedReadError::CommentMalformed { len: comment.len() };
    let footer_start = comment
        .len()
        .checked_sub(FOOTER_LEN)
        .ok_or_else(malformed)?;
    let footer = &comment[footer_start..];
    let signature_start = usize::from(u16::from_le_bytes([footer[0], footer[1]]));
    let comment_len = usize::from(u16::from_le_bytes([footer[4], footer[5]]));
    if footer[2..4] != FOOTER_MARK || comment_len != comment.len() {
        return Err(malformed());
    }
    let start = comment
        .len()
        .checked_sub(signature_start)
        .filter(|&start| start < footer_start)
        .ok_or_else(malformed)?;
    Signature::new(comment[start..footer_start].to_vec()).ok_or_else(malformed)
}

/// The manifest and the signatures of a signed payload.
pub struct SignedPayload {
    /// The manifest of the payload.
    pub manifest: DeltaArchiveManifest,
    /// The signature of the payload header and the manifest.
    pub metadata_signature: Signature,
    /// The signature of the payload up to its signatures message.
    pub payload_signature: Signature,
}

impl SignedPayload {
    /// Reads the manifest and the two signatures of the signed payload `payload`.
    ///
    /// # Errors
    ///
    /// Fails when `payload` cannot be read or is shorter than the parts that its header and its
    /// manifest declare, when the header, the manifest or a signature message cannot be parsed, or
    /// when a signature message does not have exactly one signature.
    pub fn read(payload: &dyn ByteSource) -> Result<Self, SignedReadError> {
        let metadata = PayloadMetadata::read(payload).map_err(SignedReadError::Metadata)?;
        let metadata_signature = read_signature(
            payload,
            metadata.metadata_signature_start,
            u64::from(metadata.metadata_signature_len),
        )?;
        let payload_signature = read_signature(
            payload,
            metadata
                .data_start()
                .saturating_add(metadata.manifest.signatures_offset()),
            metadata.manifest.signatures_size(),
        )?;
        Ok(Self {
            manifest: metadata.manifest,
            metadata_signature,
            payload_signature,
        })
    }
}

/// The operations of `update` as chunk operations.
///
/// # Errors
///
/// Fails at the first operation that is not a replace operation, or whose data length is missing or
/// whose SHA-256 is not 32 bytes long.
pub fn chunk_operations(update: &PartitionUpdate) -> Result<Vec<ChunkOperation>, SignedReadError> {
    update
        .operations
        .iter()
        .enumerate()
        .map(|(index, operation)| {
            let not_chunk_operation = || SignedReadError::NotChunkOperation {
                partition: update.partition_name.clone(),
                index,
            };
            Ok(ChunkOperation {
                kind: Type::try_from(operation.r#type)
                    .ok()
                    .and_then(ReplaceKind::of)
                    .map(ChunkOperationKind::from)
                    .ok_or_else(not_chunk_operation)?,
                size: operation.data_length.ok_or_else(not_chunk_operation)?,
                sha256: operation
                    .data_sha256_hash
                    .as_deref()
                    .and_then(|hash| <[u8; 32]>::try_from(hash).ok())
                    .map(Sha256Digest::from)
                    .ok_or_else(not_chunk_operation)?,
            })
        })
        .collect()
}

/// The Virtual A/B Compression settings and per-partition COW estimates of `manifest`, none when
/// `manifest` sets none of them.
///
/// # Errors
///
/// Fails when a partition with COW estimates has an invalid partition name.
pub fn snapshot_compression(
    manifest: &DeltaArchiveManifest,
) -> Result<Option<SnapshotCompression>, SignedReadError> {
    let dynamic = manifest.dynamic_partition_metadata.as_ref();
    let partitions: BTreeMap<PartitionName, CowEstimate> = manifest
        .partitions
        .iter()
        .filter_map(|update| {
            let estimate = CowEstimate {
                cow_size: update.estimate_cow_size,
                op_count_max: update.estimate_op_count_max,
            };
            (!estimate.is_empty()).then(|| {
                PartitionName::from_str(&update.partition_name)
                    .map(|partition| (partition, estimate))
                    .map_err(SignedReadError::PartitionName)
            })
        })
        .collect::<Result<_, _>>()?;
    let compression = SnapshotCompression {
        enabled: dynamic.and_then(|metadata| metadata.vabc_enabled),
        compression_param: dynamic.and_then(|metadata| metadata.vabc_compression_param.clone()),
        cow_version: dynamic.and_then(|metadata| metadata.cow_version),
        feature_set: dynamic
            .and_then(|metadata| metadata.vabc_feature_set)
            .map(|features| SnapshotCompressionFeatures {
                threaded: features.threaded,
                batch_writes: features.batch_writes,
            }),
        compression_factor: dynamic.and_then(|metadata| metadata.compression_factor),
        disable_ublk: dynamic.and_then(|metadata| metadata.disable_ublk),
        partitions,
    };
    Ok((!compression.is_empty()).then_some(compression))
}

/// The only signature of the signature message of `len` bytes at `start` of `payload`.
fn read_signature(
    payload: &dyn ByteSource,
    start: u64,
    len: u64,
) -> Result<Signature, SignedReadError> {
    let bytes = payload
        .read_exactly(start, len)
        .map_err(SignedReadError::Read)?;
    let message = Signatures::decode(bytes.as_slice()).map_err(SignedReadError::Signatures)?;
    match message.signatures.as_slice() {
        [signature] => signature
            .data
            .clone()
            .and_then(Signature::new)
            .ok_or(SignedReadError::SignatureCount { count: 0 }),
        signatures => Err(SignedReadError::SignatureCount {
            count: signatures.len(),
        }),
    }
}

/// Why a signed OTA package or its payload cannot be read.
#[derive(Debug)]
pub enum SignedReadError {
    /// The payload cannot be read.
    Read(SourceError),
    /// The zip comment is not a signature with the footer written by signapk.
    CommentMalformed {
        /// The length of the comment in bytes.
        len: usize,
    },
    /// The header or the manifest of the payload cannot be read.
    Metadata(MetadataReadError),
    /// A signatures message of the payload cannot be decoded.
    Signatures(prost::DecodeError),
    /// A signatures message does not contain exactly one signature.
    SignatureCount {
        /// How many signatures the message contains.
        count: usize,
    },
    /// An operation of the payload does not replace a chunk with data of a listed length and
    /// SHA-256.
    NotChunkOperation {
        /// The partition of the operation.
        partition: String,
        /// The index of the operation in the partition.
        index: usize,
    },
    /// A partition with COW estimates in the payload does not have a valid partition name.
    PartitionName(InvalidText),
}

impl fmt::Display for SignedReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(source) => write!(f, "the payload cannot be read: {source}"),
            Self::CommentMalformed { len } => write!(
                f,
                "its zip comment of {len} bytes is not a signature with the footer of signapk"
            ),
            Self::Metadata(source) => source.fmt(f),
            Self::Signatures(source) => write!(
                f,
                "a signature message of the payload cannot be decoded: {source}"
            ),
            Self::SignatureCount { count } => write!(
                f,
                "a signature message of the payload has {count} signatures, but the reader expects one"
            ),
            Self::NotChunkOperation { partition, index } => write!(
                f,
                "operation {index} of {partition} in the payload does not replace a chunk with \
                 data of a listed length and SHA-256"
            ),
            Self::PartitionName(source) => {
                write!(
                    f,
                    "a partition of the payload has an invalid name: {source}"
                )
            }
        }
    }
}

impl Error for SignedReadError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Read(source) => Some(source),
            Self::Metadata(source) => Some(source),
            Self::Signatures(source) => Some(source),
            Self::PartitionName(source) => Some(source),
            Self::CommentMalformed { .. }
            | Self::SignatureCount { .. }
            | Self::NotChunkOperation { .. } => None,
        }
    }
}
