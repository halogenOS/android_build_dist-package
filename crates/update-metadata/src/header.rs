// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::fmt;

pub(crate) const PAYLOAD_MAGIC: [u8; 4] = *b"CrAU";

pub(crate) const PAYLOAD_MAJOR_VERSION: u64 = 2;

pub const FULL_PAYLOAD_MINOR_VERSION: u32 = 0;

const VERSION_AT: usize = 4;
const MANIFEST_LEN_AT: usize = 12;
const SIGNATURE_LEN_AT: usize = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PayloadHeader {
    pub manifest_len: u64,
    pub metadata_signature_len: u32,
}

impl PayloadHeader {
    pub const LEN: usize = SIGNATURE_LEN_AT + 4;

    #[must_use]
    pub fn to_bytes(self) -> [u8; Self::LEN] {
        let mut bytes = [0; Self::LEN];
        bytes[..VERSION_AT].copy_from_slice(&PAYLOAD_MAGIC);
        bytes[VERSION_AT..MANIFEST_LEN_AT].copy_from_slice(&PAYLOAD_MAJOR_VERSION.to_be_bytes());
        bytes[MANIFEST_LEN_AT..SIGNATURE_LEN_AT].copy_from_slice(&self.manifest_len.to_be_bytes());
        bytes[SIGNATURE_LEN_AT..].copy_from_slice(&self.metadata_signature_len.to_be_bytes());
        bytes
    }

    /// Reads the header at the start of a payload.
    ///
    /// # Errors
    ///
    /// Fails when `bytes` does not start with the payload magic, or when it declares another major
    /// version than `PAYLOAD_MAJOR_VERSION`.
    pub fn parse(bytes: &[u8; Self::LEN]) -> Result<Self, HeaderError> {
        let magic = field(bytes, 0);
        if magic != PAYLOAD_MAGIC {
            return Err(HeaderError::NotPayload { found: magic });
        }
        let version = u64::from_be_bytes(field(bytes, VERSION_AT));
        if version != PAYLOAD_MAJOR_VERSION {
            return Err(HeaderError::UnsupportedVersion { version });
        }
        Ok(Self {
            manifest_len: u64::from_be_bytes(field(bytes, MANIFEST_LEN_AT)),
            metadata_signature_len: u32::from_be_bytes(field(bytes, SIGNATURE_LEN_AT)),
        })
    }
}

fn field<const N: usize>(header: &[u8; PayloadHeader::LEN], offset: usize) -> [u8; N] {
    let mut field = [0; N];
    field.copy_from_slice(&header[offset..offset + N]);
    field
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderError {
    NotPayload { found: [u8; 4] },
    UnsupportedVersion { version: u64 },
}

impl fmt::Display for HeaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotPayload { found } => {
                write!(
                    f,
                    "it starts with {found:02x?}, not with {PAYLOAD_MAGIC:02x?}"
                )
            }
            Self::UnsupportedVersion { version } => {
                write!(f, "it has version {version}, not {PAYLOAD_MAJOR_VERSION}")
            }
        }
    }
}

impl Error for HeaderError {}
