// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::fmt;
use std::rc::Rc;
use std::str::FromStr;

use byte_io::{ByteSource, SliceSource, SourceError};
use ota_package::{
    CERTIFICATE_ENTRY, SignedPayload, SignedReadError, chunk_operations, snapshot_compression,
};
use release::{InvalidText, OtaCertificate, Signature, SnapshotCompression};
use sha256::Sha256Digest;
use stock_package::{PackageArchive, PackageArchiveError, PayloadEntry};

use crate::partition_check::{PayloadPartition, SignedPartition};

pub(crate) fn open_package_archive(
    package: &Rc<dyn ByteSource>,
) -> Result<PackageArchive, OtaPackageReadError> {
    PackageArchive::read(Rc::clone(package)).map_err(OtaPackageReadError::Archive)
}

/// The file of the entry `name` of `archive`, none when the archive does not have such an entry.
pub(crate) fn read_entry(
    archive: &PackageArchive,
    name: &'static str,
) -> Result<Option<Vec<u8>>, OtaPackageReadError> {
    archive
        .read_entry(name)
        .map_err(OtaPackageReadError::Archive)
}

/// The file of the entry `name` of `archive`, which every OTA package has.
pub(crate) fn read_required_entry(
    archive: &PackageArchive,
    name: &'static str,
) -> Result<Vec<u8>, OtaPackageReadError> {
    read_entry(archive, name)?.ok_or(OtaPackageReadError::EntryMissing { name })
}

pub(crate) fn read_certificate(
    archive: &PackageArchive,
) -> Result<OtaCertificate, OtaPackageReadError> {
    let certificate = read_required_entry(archive, CERTIFICATE_ENTRY)?;
    OtaCertificate::from_str(&String::from_utf8_lossy(&certificate))
        .map_err(OtaPackageReadError::Certificate)
}

pub(crate) struct PackagePayload {
    pub(crate) bytes: SliceSource,
    pub(crate) crc32: u32,
    pub(crate) partitions: Vec<SignedPartition>,
    pub(crate) snapshot_compression: Option<SnapshotCompression>,
    pub(crate) metadata_signature: Signature,
    pub(crate) payload_signature: Signature,
}

/// The payload entry of the OTA package of `archive`, with the partitions and the signatures listed
/// by the payload.
pub(crate) fn read_signed_payload(
    archive: &PackageArchive,
) -> Result<PackagePayload, OtaPackageReadError> {
    let PayloadEntry { bytes, crc32 } = archive
        .payload_entry()
        .map_err(OtaPackageReadError::Archive)?;
    let SignedPayload {
        manifest,
        metadata_signature,
        payload_signature,
    } = SignedPayload::read(&bytes).map_err(OtaPackageReadError::Signatures)?;
    let snapshot_compression =
        snapshot_compression(&manifest).map_err(OtaPackageReadError::Signatures)?;
    let partitions = manifest
        .partitions
        .into_iter()
        .map(|update| {
            let operations = chunk_operations(&update).map_err(OtaPackageReadError::Signatures)?;
            let info = update.new_partition_info.unwrap_or_default();
            let image = PayloadPartition::new(
                update.partition_name,
                info.size,
                info.hash
                    .and_then(|hash| <[u8; 32]>::try_from(hash).ok())
                    .map(Sha256Digest::from),
            );
            Ok(SignedPartition::new(image, operations))
        })
        .collect::<Result<_, _>>()?;
    Ok(PackagePayload {
        bytes,
        crc32,
        partitions,
        snapshot_compression,
        metadata_signature,
        payload_signature,
    })
}

#[derive(Debug)]
pub(crate) enum OtaPackageReadError {
    Read(SourceError),
    Archive(PackageArchiveError),
    EntryMissing { name: &'static str },
    Certificate(InvalidText),
    Signatures(SignedReadError),
}

impl fmt::Display for OtaPackageReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(source) => write!(f, "it cannot be read: {source}"),
            Self::Archive(source) => source.fmt(f),
            Self::EntryMissing { name } => write!(f, "it is not an OTA package: it has no {name}"),
            Self::Certificate(source) => write!(f, "{CERTIFICATE_ENTRY}: {source}"),
            Self::Signatures(source) => source.fmt(f),
        }
    }
}

impl Error for OtaPackageReadError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Read(source) => Some(source),
            Self::Archive(source) => Some(source),
            Self::Certificate(source) => Some(source),
            Self::Signatures(source) => Some(source),
            Self::EntryMissing { .. } => None,
        }
    }
}
