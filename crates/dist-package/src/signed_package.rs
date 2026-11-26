// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::io::{self, Read};
use std::path::Path;
use std::rc::Rc;

use byte_io::{ByteSource, READ_PIECE_LEN, Scratch, SourceBody};
use failure_text::REPORT_DEFECT;
use ota_package::{
    APEX_INFO_ENTRY, AVB_PUBLIC_KEY_ENTRY, CARE_MAP_ENTRY, METADATA_PROTO_ENTRY,
    PartitionStateError, PayloadImageSource, comment_signature, package_entries,
    read_partition_builds, write_on_threads,
};
use release::{
    Base64Bytes, OtaCertificate, Package, PackageFacts, PackageSignatures, PartitionBuild,
    PartitionName, Signature,
};
use sha256::Sha256Digest;
use zip::ZipArchive;
use zip::result::ZipError;

use crate::error::CommandError;
use crate::files::open_file;
use crate::ota_package_read::{
    OtaPackageReadError, PackagePayload, open_package_archive, read_certificate,
    read_signed_payload,
};
use crate::partition_check::{SignedPartition, check_partitions};
use crate::written_bytes::{RewriteFailure, WrittenBytes};

const LABEL: &str = "the OTA package";

pub(crate) struct SignedPackage {
    pub(crate) certificate: OtaCertificate,
    pub(crate) apex_info: Option<Base64Bytes>,
    pub(crate) care_map: Option<Base64Bytes>,
    pub(crate) avb_public_key: Option<Base64Bytes>,
    pub(crate) partition_builds: BTreeMap<PartitionName, PartitionBuild>,
    entries: Vec<String>,
    partitions: Vec<SignedPartition>,
    payload_crc32: u32,
    metadata_signature: Signature,
    payload_signature: Signature,
    whole_file_signature: Signature,
    sha256: Sha256Digest,
    size: u64,
}

impl SignedPackage {
    pub(crate) fn read(path: &Path) -> Result<Self, CommandError> {
        let source: Rc<dyn ByteSource> = Rc::new(open_file(path)?);
        Self::from_source(&source).map_err(|source| CommandError::SignedPackage {
            path: path.to_owned(),
            source,
        })
    }

    fn from_source(package: &Rc<dyn ByteSource>) -> Result<Self, SignedPackageError> {
        let sha256 = Sha256Digest::of_body(
            &SourceBody::new(Rc::clone(package)),
            &mut Scratch::new(READ_PIECE_LEN),
        )
        .map_err(OtaPackageReadError::Read)?;
        let mut archive = open_package_archive(package)?;
        let whole_file_signature =
            comment_signature(archive.comment()).map_err(OtaPackageReadError::Signatures)?;
        let entries = archive
            .file_names_raw()
            .map(|name| String::from_utf8_lossy(name).into_owned())
            .collect();
        let certificate = read_certificate(&mut archive)?;
        let mut copied_entry = |name| copied_entry(&mut archive, name);
        let (apex_info, care_map, avb_public_key) = (
            copied_entry(APEX_INFO_ENTRY)?,
            copied_entry(CARE_MAP_ENTRY)?,
            copied_entry(AVB_PUBLIC_KEY_ENTRY)?,
        );
        let metadata = copied_entry(METADATA_PROTO_ENTRY)?
            .ok_or(OtaPackageReadError::Zip(ZipError::FileNotFound))?;
        let partition_builds =
            read_partition_builds(metadata.as_bytes()).map_err(SignedPackageError::Metadata)?;
        let PackagePayload {
            crc32,
            partitions,
            metadata_signature,
            payload_signature,
            ..
        } = read_signed_payload(&mut archive, package)?;
        Ok(Self {
            certificate,
            apex_info,
            care_map,
            avb_public_key,
            partition_builds,
            entries,
            partitions,
            payload_crc32: crc32,
            metadata_signature,
            payload_signature,
            whole_file_signature,
            sha256,
            size: package.len(),
        })
    }

    pub(crate) fn package(
        self,
        facts: PackageFacts,
        images: Vec<PayloadImageSource>,
    ) -> Result<Package, SignedPackageError> {
        let rewrite = |failure| SignedPackageError::Rewrite(Box::new(failure));
        let entries: Vec<String> = package_entries(&facts)
            .into_iter()
            .map(str::to_owned)
            .collect();
        if entries != self.entries {
            return Err(SignedPackageError::Entries {
                written: entries,
                signed: self.entries,
            });
        }
        let partitions = check_partitions(self.partitions, &images)
            .map_err(|difference| rewrite(RewriteFailure::Partitions(*difference)))?;
        let package = Package {
            facts,
            partitions,
            payload_crc32: self.payload_crc32,
            signatures: PackageSignatures {
                metadata: self.metadata_signature,
                payload: self.payload_signature,
                whole_file: self.whole_file_signature,
            },
            sha256: self.sha256,
            size: self.size,
            uncompressed_payload: None,
        };
        let mut written = WrittenBytes::new(LABEL, package.sha256, package.size);
        write_on_threads(&package, images, |bytes| written.take(bytes)).map_err(|source| {
            rewrite(RewriteFailure::Write {
                label: LABEL,
                source,
            })
        })?;
        written
            .finish()
            .map_err(|difference| rewrite(RewriteFailure::Bytes(difference)))?;
        Ok(package)
    }
}

fn copied_entry<R: Read + io::Seek>(
    archive: &mut ZipArchive<R>,
    name: &str,
) -> Result<Option<Base64Bytes>, OtaPackageReadError> {
    let mut entry = match archive.by_name(name) {
        Ok(entry) => entry,
        Err(ZipError::FileNotFound) => return Ok(None),
        Err(source) => return Err(OtaPackageReadError::Zip(source)),
    };
    let mut bytes = Vec::new();
    let _len = entry
        .read_to_end(&mut bytes)
        .map_err(|source| OtaPackageReadError::Zip(ZipError::Io(source)))?;
    Ok(Some(Base64Bytes::new(bytes)))
}

#[derive(Debug)]
pub(crate) enum SignedPackageError {
    Read(OtaPackageReadError),
    Metadata(PartitionStateError),
    Entries {
        written: Vec<String>,
        signed: Vec<String>,
    },
    Rewrite(Box<RewriteFailure>),
}

impl From<OtaPackageReadError> for SignedPackageError {
    fn from(source: OtaPackageReadError) -> Self {
        Self::Read(source)
    }
}

impl SignedPackageError {
    pub(crate) fn next_step(&self) -> &'static str {
        match self {
            Self::Read(_) | Self::Metadata(_) => {
                "Give --ota-package the OTA package signed by the signing run that wrote the \
                 target-files directory, then run the command again."
            }
            Self::Entries { .. } | Self::Rewrite(_) => REPORT_DEFECT,
        }
    }
}

impl fmt::Display for SignedPackageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(source) => source.fmt(f),
            Self::Metadata(source) => write!(f, "{METADATA_PROTO_ENTRY}: {source}"),
            Self::Entries { written, signed } => write!(
                f,
                "the facts of the release give the zip entries {}, and the signed package has {}, \
                 so the signatures do not apply",
                written.join(", "),
                signed.join(", ")
            ),
            Self::Rewrite(failure) => failure.fmt(f),
        }
    }
}

impl Error for SignedPackageError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Read(source) => Some(source),
            Self::Metadata(source) => Some(source),
            Self::Rewrite(failure) => failure.source(),
            Self::Entries { .. } => None,
        }
    }
}
