// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::path::Path;
use std::rc::Rc;

use byte_io::{ByteSource, READ_PIECE_LEN, Scratch, SourceBody, to_len};
use failure_text::REPORT_DEFECT;
use ota_package::{CERTIFICATE_ENTRY, PayloadImageSource, write_payload_on_threads};
use release::{
    Base64Bytes, ChunkOperation, OtaCertificate, PackageFacts, PartitionName, Signature,
    UncompressedPayload, WrittenImage,
};
use sha256::Sha256Digest;

use crate::error::CommandError;
use crate::files::open_file;
use crate::ota_package_read::{
    OtaPackageReadError, PackagePayload, open_package_archive, read_certificate,
    read_signed_payload,
};
use crate::partition_check::{SignedPartition, check_partitions};
use crate::written_bytes::{RewriteFailure, WrittenBytes};

const LABEL: &str = "the uncompressed payload";

pub(crate) struct SignedUncompressedPayload {
    certificate: OtaCertificate,
    partitions: Vec<SignedPartition>,
    metadata_signature: Signature,
    payload_signature: Signature,
    sha256: Sha256Digest,
    size: u64,
}

pub(crate) struct CheckedUncompressedPayload {
    pub(crate) metadata_file: Vec<u8>,
    metadata_size: u64,
    signatures: Base64Bytes,
    sha256: Sha256Digest,
    size: u64,
}

impl CheckedUncompressedPayload {
    pub(crate) fn listed(self, metadata_file: WrittenImage) -> UncompressedPayload {
        UncompressedPayload {
            metadata_file,
            metadata_size: self.metadata_size,
            signatures: self.signatures,
            sha256: self.sha256,
            size: self.size,
        }
    }
}

impl SignedUncompressedPayload {
    pub(crate) fn read(path: &Path) -> Result<Self, CommandError> {
        let source: Rc<dyn ByteSource> = Rc::new(open_file(path)?);
        Self::from_source(&source).map_err(|source| CommandError::UncompressedPayload {
            path: path.to_owned(),
            source: UncompressedPayloadError::Read(source),
        })
    }

    fn from_source(package: &Rc<dyn ByteSource>) -> Result<Self, OtaPackageReadError> {
        let mut archive = open_package_archive(package)?;
        let certificate = read_certificate(&mut archive)?;
        let PackagePayload {
            bytes,
            partitions,
            metadata_signature,
            payload_signature,
            ..
        } = read_signed_payload(&mut archive, package)?;
        let payload: Rc<dyn ByteSource> = Rc::new(bytes);
        let sha256 = Sha256Digest::of_body(
            &SourceBody::new(Rc::clone(&payload)),
            &mut Scratch::new(READ_PIECE_LEN),
        )
        .map_err(OtaPackageReadError::Read)?;
        Ok(Self {
            certificate,
            partitions,
            metadata_signature,
            payload_signature,
            sha256,
            size: payload.len(),
        })
    }

    pub(crate) fn check(
        self,
        facts: &PackageFacts,
        images: Vec<PayloadImageSource>,
    ) -> Result<CheckedUncompressedPayload, UncompressedPayloadError> {
        if self.certificate != facts.ota_certificate {
            return Err(UncompressedPayloadError::CertificateDiffers);
        }
        let rewrite = |failure| UncompressedPayloadError::Rewrite(Box::new(failure));
        let partitions = check_partitions(self.partitions, &images)
            .map_err(|difference| rewrite(RewriteFailure::Partitions(*difference)))?;
        check_uncompressed(&partitions)?;
        let mut written = WrittenBytes::new(LABEL, self.sha256, self.size);
        let framing = write_payload_on_threads(
            facts,
            &partitions,
            &self.metadata_signature,
            &self.payload_signature,
            images,
            |bytes| written.take(bytes),
        )
        .map_err(|source| {
            rewrite(RewriteFailure::Write {
                label: LABEL,
                source,
            })
        })?;
        written
            .finish()
            .map_err(|difference| rewrite(RewriteFailure::Bytes(difference)))?;
        Ok(CheckedUncompressedPayload {
            metadata_file: framing.head().to_vec(),
            metadata_size: to_len(framing.header_and_manifest().len()),
            signatures: Base64Bytes::new(framing.tail().to_vec()),
            sha256: self.sha256,
            size: self.size,
        })
    }
}

fn check_uncompressed(
    partitions: &BTreeMap<PartitionName, Vec<ChunkOperation>>,
) -> Result<(), UncompressedPayloadError> {
    let compressed = partitions.iter().find_map(|(partition, operations)| {
        operations
            .iter()
            .position(|operation| operation.kind.compresses())
            .map(|index| (partition, index))
    });
    match compressed {
        Some((partition, index)) => Err(UncompressedPayloadError::Compressed {
            partition: partition.clone(),
            index,
        }),
        None => Ok(()),
    }
}

#[derive(Debug)]
pub(crate) enum UncompressedPayloadError {
    Read(OtaPackageReadError),
    CertificateDiffers,
    Compressed {
        partition: PartitionName,
        index: usize,
    },
    Rewrite(Box<RewriteFailure>),
}

impl UncompressedPayloadError {
    pub(crate) fn next_step(&self) -> &'static str {
        const OTHER_PACKAGE: &str = "Give --uncompressed-ota-package the OTA package signed by the \
                                     signing run with --disable_replace_compression from the same \
                                     target-files directory, then run the command again.";
        match self {
            Self::Read(_) | Self::Compressed { .. } => OTHER_PACKAGE,
            Self::CertificateDiffers => {
                "Give --uncompressed-ota-package an OTA package signed by the signing run with the \
                 same key as the package given to --ota-package, then run the command again."
            }
            Self::Rewrite(failure) => match **failure {
                RewriteFailure::Partitions(_) | RewriteFailure::Bytes(_) => OTHER_PACKAGE,
                RewriteFailure::Write { .. } => REPORT_DEFECT,
            },
        }
    }
}

impl fmt::Display for UncompressedPayloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(source) => source.fmt(f),
            Self::CertificateDiffers => write!(
                f,
                "its {CERTIFICATE_ENTRY} differs from the one in the package given to \
                 --ota-package"
            ),
            Self::Compressed { partition, index } => write!(
                f,
                "operation {index} of {partition} in the payload compresses its data, so the \
                 phone would have to compress the chunk again to send it"
            ),
            Self::Rewrite(failure) => failure.fmt(f),
        }
    }
}

impl Error for UncompressedPayloadError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Read(source) => Some(source),
            Self::Rewrite(failure) => failure.source(),
            Self::CertificateDiffers | Self::Compressed { .. } => None,
        }
    }
}
