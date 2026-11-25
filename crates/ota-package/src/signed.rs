// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::fmt;

use byte_io::{ByteSource, SourceError, to_len};
use prost::Message;
use release::{ChunkOperation, Signature};
use sha256::Sha256Digest;
use update_metadata::install_operation::Type;
use update_metadata::{
    DeltaArchiveManifest, HeaderError, PartitionUpdate, PayloadHeader, Signatures,
};

use crate::operation::operation_kind;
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

pub struct SignedPayload {
    pub manifest: DeltaArchiveManifest,
    pub metadata_signature: Signature,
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
        let manifest_start = to_len(PayloadHeader::LEN);
        if payload.len() < manifest_start {
            return Err(SignedReadError::PayloadShort {
                start: 0,
                len: manifest_start,
            });
        }
        let mut header_bytes = [0; PayloadHeader::LEN];
        payload
            .read_at(0, &mut header_bytes)
            .map_err(SignedReadError::Read)?;
        let header = PayloadHeader::parse(&header_bytes).map_err(SignedReadError::Header)?;
        let manifest = DeltaArchiveManifest::decode(
            read_range(payload, manifest_start, header.manifest_len)?.as_slice(),
        )
        .map_err(SignedReadError::Manifest)?;
        let metadata_signature_start = end_of(manifest_start, header.manifest_len)?;
        let metadata_signature_len = u64::from(header.metadata_signature_len);
        let data_start = end_of(metadata_signature_start, metadata_signature_len)?;
        let metadata_signature = only_signature(&read_range(
            payload,
            metadata_signature_start,
            metadata_signature_len,
        )?)?;
        let payload_signature = only_signature(&read_range(
            payload,
            end_of(data_start, manifest.signatures_offset())?,
            manifest.signatures_size(),
        )?)?;
        Ok(Self {
            manifest,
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
                    .and_then(operation_kind)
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

fn only_signature(bytes: &[u8]) -> Result<Signature, SignedReadError> {
    let message = Signatures::decode(bytes).map_err(SignedReadError::Signatures)?;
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

fn read_range(payload: &dyn ByteSource, start: u64, len: u64) -> Result<Vec<u8>, SignedReadError> {
    let bytes = payload
        .read_up_to(start, len)
        .map_err(SignedReadError::Read)?;
    if to_len(bytes.len()) < len {
        return Err(SignedReadError::PayloadShort { start, len });
    }
    Ok(bytes)
}

/// The end of the `len` bytes at `start` of the payload.
fn end_of(start: u64, len: u64) -> Result<u64, SignedReadError> {
    start
        .checked_add(len)
        .ok_or(SignedReadError::PayloadShort { start, len })
}

#[derive(Debug)]
pub enum SignedReadError {
    Read(SourceError),
    CommentMalformed { len: usize },
    Header(HeaderError),
    Manifest(prost::DecodeError),
    Signatures(prost::DecodeError),
    PayloadShort { start: u64, len: u64 },
    SignatureCount { count: usize },
    NotChunkOperation { partition: String, index: usize },
}

impl fmt::Display for SignedReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(source) => write!(f, "the payload cannot be read: {source}"),
            Self::CommentMalformed { len } => write!(
                f,
                "its zip comment of {len} bytes is not a signature with the footer of signapk"
            ),
            Self::Header(source) => {
                write!(f, "the payload does not have a payload header: {source}")
            }
            Self::Manifest(source) => {
                write!(f, "the manifest of the payload cannot be decoded: {source}")
            }
            Self::Signatures(source) => write!(
                f,
                "a signature message of the payload cannot be decoded: {source}"
            ),
            Self::PayloadShort { start, len } => write!(
                f,
                "the payload ends before the {len} bytes at offset {start}"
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
        }
    }
}

impl Error for SignedReadError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Read(source) => Some(source),
            Self::Header(source) => Some(source),
            Self::Manifest(source) | Self::Signatures(source) => Some(source),
            Self::CommentMalformed { .. }
            | Self::PayloadShort { .. }
            | Self::SignatureCount { .. }
            | Self::NotChunkOperation { .. } => None,
        }
    }
}
