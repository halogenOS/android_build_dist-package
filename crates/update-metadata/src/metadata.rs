// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::fmt;

use byte_io::{ByteSource, SourceError, to_len};
use prost::{DecodeError, Message};

use crate::{DeltaArchiveManifest, HeaderError, PayloadHeader};

/// The manifest of a payload and the place of its metadata signature, which its data follows.
pub struct PayloadMetadata {
    /// The manifest of the payload.
    pub manifest: DeltaArchiveManifest,
    /// The offset in the payload of the signatures of its metadata.
    pub metadata_signature_start: u64,
    /// The number of bytes of the signatures of the metadata.
    pub metadata_signature_len: u32,
}

impl PayloadMetadata {
    /// Reads the header and the manifest at the start of the payload `payload`.
    ///
    /// # Errors
    ///
    /// Fails when `payload` cannot be read or ends before the manifest declared by its header,
    /// or when the header or the manifest cannot be parsed.
    pub fn read(payload: &dyn ByteSource) -> Result<Self, MetadataReadError> {
        let mut header = [0; PayloadHeader::LEN];
        payload
            .read_at(0, &mut header)
            .map_err(MetadataReadError::Read)?;
        let PayloadHeader {
            manifest_len,
            metadata_signature_len,
        } = PayloadHeader::parse(&header).map_err(MetadataReadError::Header)?;
        let manifest_start = to_len(PayloadHeader::LEN);
        let manifest = DeltaArchiveManifest::decode(
            payload
                .read_exactly(manifest_start, manifest_len)
                .map_err(MetadataReadError::Read)?
                .as_slice(),
        )
        .map_err(MetadataReadError::Manifest)?;
        Ok(Self {
            manifest,
            metadata_signature_start: manifest_start.saturating_add(manifest_len),
            metadata_signature_len,
        })
    }

    /// The offset in the payload at which the data of its operations starts.
    #[must_use]
    pub fn data_start(&self) -> u64 {
        self.metadata_signature_start
            .saturating_add(u64::from(self.metadata_signature_len))
    }
}

/// Why the metadata of a payload cannot be read.
#[derive(Debug)]
pub enum MetadataReadError {
    /// The payload cannot be read.
    Read(SourceError),
    /// The payload does not start with a payload header that this crate reads.
    Header(HeaderError),
    /// The manifest cannot be decoded.
    Manifest(DecodeError),
}

impl fmt::Display for MetadataReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(source) => write!(f, "the payload cannot be read: {source}"),
            Self::Header(source) => {
                write!(f, "the payload does not have a payload header: {source}")
            }
            Self::Manifest(source) => {
                write!(f, "the manifest of the payload cannot be decoded: {source}")
            }
        }
    }
}

impl Error for MetadataReadError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Read(source) => Some(source),
            Self::Header(source) => Some(source),
            Self::Manifest(source) => Some(source),
        }
    }
}
