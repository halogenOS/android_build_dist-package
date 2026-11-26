// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::fmt;
use std::io::{BufReader, Read};
use std::rc::Rc;
use std::str::FromStr;

use byte_io::{ByteSource, SliceSource, SourceCursor, SourceError};
use ota_package::{
    CERTIFICATE_ENTRY, PAYLOAD_ENTRY, SignedPayload, SignedReadError, chunk_operations,
};
use release::{InvalidText, OtaCertificate, Signature};
use sha256::Sha256Digest;
use zip::result::ZipError;
use zip::{CompressionMethod, ZipArchive};
use zip_records::LONGEST_END_RECORD_LEN;

use crate::partition_check::{PayloadPartition, SignedPartition};

pub(crate) type PackageArchive = ZipArchive<BufReader<SourceCursor>>;

pub(crate) fn open_package_archive(
    package: &Rc<dyn ByteSource>,
) -> Result<PackageArchive, OtaPackageReadError> {
    let input = BufReader::with_capacity(
        LONGEST_END_RECORD_LEN,
        SourceCursor::new(Rc::clone(package)),
    );
    ZipArchive::new(input).map_err(OtaPackageReadError::Zip)
}

pub(crate) fn read_certificate(
    archive: &mut PackageArchive,
) -> Result<OtaCertificate, OtaPackageReadError> {
    let mut certificate = String::new();
    let _certificate_len = archive
        .by_name(CERTIFICATE_ENTRY)
        .map_err(OtaPackageReadError::Zip)?
        .read_to_string(&mut certificate)
        .map_err(|source| OtaPackageReadError::Zip(ZipError::Io(source)))?;
    OtaCertificate::from_str(&certificate).map_err(OtaPackageReadError::Certificate)
}

pub(crate) struct PackagePayload {
    pub(crate) bytes: SliceSource,
    pub(crate) crc32: u32,
    pub(crate) partitions: Vec<SignedPartition>,
    pub(crate) metadata_signature: Signature,
    pub(crate) payload_signature: Signature,
}

/// The payload entry of `archive`, the zip archive read from `package`, with the partitions and
/// the signatures listed by the payload.
pub(crate) fn read_signed_payload(
    archive: &mut PackageArchive,
    package: &Rc<dyn ByteSource>,
) -> Result<PackagePayload, OtaPackageReadError> {
    let entry = archive
        .by_name_raw(PAYLOAD_ENTRY.as_bytes())
        .map_err(OtaPackageReadError::Zip)?;
    if entry.compression() != CompressionMethod::Stored {
        return Err(OtaPackageReadError::PayloadCompressed);
    }
    let start = entry
        .data_start()
        .expect("opening an entry reads its local header and with it the start of its data");
    let bytes = SliceSource::new(Rc::clone(package), start, entry.compressed_size())
        .map_err(OtaPackageReadError::Read)?;
    let crc32 = entry.crc32();
    let SignedPayload {
        manifest,
        metadata_signature,
        payload_signature,
    } = SignedPayload::read(&bytes).map_err(OtaPackageReadError::Signatures)?;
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
        metadata_signature,
        payload_signature,
    })
}

#[derive(Debug)]
pub(crate) enum OtaPackageReadError {
    Read(SourceError),
    Zip(ZipError),
    Certificate(InvalidText),
    PayloadCompressed,
    Signatures(SignedReadError),
}

impl fmt::Display for OtaPackageReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(source) => write!(f, "it cannot be read: {source}"),
            Self::Zip(source) => write!(f, "it is not an OTA package: {source}"),
            Self::Certificate(source) => write!(f, "{CERTIFICATE_ENTRY}: {source}"),
            Self::PayloadCompressed => write!(f, "{PAYLOAD_ENTRY} is compressed"),
            Self::Signatures(source) => source.fmt(f),
        }
    }
}

impl Error for OtaPackageReadError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Read(source) => Some(source),
            Self::Zip(source) => Some(source),
            Self::Certificate(source) => Some(source),
            Self::Signatures(source) => Some(source),
            Self::PayloadCompressed => None,
        }
    }
}
