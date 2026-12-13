// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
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
    PartitionName, Signature, SnapshotCompression,
};
use sha256::Sha256Digest;

use crate::error::CommandError;
use crate::files::open_file;
use crate::ota_package_read::{
    OtaPackageReadError, PackagePayload, open_package_archive, read_certificate, read_entry,
    read_required_entry, read_signed_payload,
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
    pub(crate) snapshot_compression: Option<SnapshotCompression>,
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
        let archive = open_package_archive(package)?;
        let whole_file_signature =
            comment_signature(archive.comment().map_err(OtaPackageReadError::Archive)?)
                .map_err(OtaPackageReadError::Signatures)?;
        let entries = archive
            .entry_names()
            .map_err(OtaPackageReadError::Archive)?;
        let certificate = read_certificate(&archive)?;
        let copied_entry =
            |name| read_entry(&archive, name).map(|bytes| bytes.map(Base64Bytes::new));
        let (apex_info, care_map, avb_public_key) = (
            copied_entry(APEX_INFO_ENTRY)?,
            copied_entry(CARE_MAP_ENTRY)?,
            copied_entry(AVB_PUBLIC_KEY_ENTRY)?,
        );
        let metadata = read_required_entry(&archive, METADATA_PROTO_ENTRY)?;
        let partition_builds =
            read_partition_builds(&metadata).map_err(SignedPackageError::Metadata)?;
        let PackagePayload {
            crc32,
            partitions,
            snapshot_compression,
            metadata_signature,
            payload_signature,
            ..
        } = read_signed_payload(&archive)?;
        Ok(Self {
            certificate,
            apex_info,
            care_map,
            avb_public_key,
            partition_builds,
            snapshot_compression,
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

#[derive(Debug)]
pub(crate) enum SignedPackageError {
    Read(OtaPackageReadError),
    Metadata(PartitionStateError),
    SnapshotCompressionWithoutSuper,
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
            Self::Read(_) | Self::Metadata(_) | Self::SnapshotCompressionWithoutSuper => {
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
            Self::SnapshotCompressionWithoutSuper => f.write_str(
                "its payload lists snapshot compression, but the target-files directory has no \
                 super partition",
            ),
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
            Self::SnapshotCompressionWithoutSuper | Self::Entries { .. } => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::rc::Rc;
    use std::str::FromStr;

    use byte_io::{MemorySource, to_len};
    use ota_package::{PayloadImage, PayloadImageSource, write_on_threads};
    use release::{
        BuildFacts, BuildTime, ChunkOperation, ChunkOperationKind, CowEstimate, OtaCertificate,
        Package, PackageFacts, PackageSignatures, PartitionName, PropertyValue, Signature,
        SnapshotCompression, SnapshotCompressionFeatures, SuperGroup, SuperGroupName,
        SuperPartition,
    };
    use sha256::Sha256Digest;

    use super::SignedPackage;
    use crate::temp_folder::TempFolder;
    use crate::uncompressed_payload::{SignedUncompressedPayload, UncompressedPayloadError};
    use crate::written_bytes::RewriteFailure;

    fn sample_facts(compression: Option<SnapshotCompression>) -> PackageFacts {
        let property = |value: &str| PropertyValue::from_str(value).unwrap();
        let system = PartitionName::from_str("system").unwrap();
        PackageFacts {
            build: BuildFacts {
                device: property("device"),
                fingerprint: property("maker/device/device:17/CP2A/1:user/release-keys"),
                incremental: property("1"),
                sdk_level: 37,
                security_patch_level: property("2026-11-05"),
                timestamp: BuildTime::try_from(1_797_195_046).unwrap(),
            },
            super_partition: Some(SuperPartition {
                groups: vec![SuperGroup {
                    name: SuperGroupName::from_str("qti_dynamic_partitions").unwrap(),
                    size: 1024 * 1024,
                    partitions: vec![system],
                }],
                snapshots: true,
                compression,
            }),
            ota_certificate: OtaCertificate::from_str(
                "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n",
            )
            .unwrap(),
            apex_info: None,
            care_map: None,
            avb_public_key: None,
            partition_builds: BTreeMap::new(),
            postinstall: BTreeMap::new(),
        }
    }

    fn build_signed_ota_zip(facts: PackageFacts, image_bytes: &[u8]) -> Vec<u8> {
        let system = PartitionName::from_str("system").unwrap();
        let operations = BTreeMap::from([(
            system.clone(),
            vec![ChunkOperation {
                kind: ChunkOperationKind::Replace,
                size: to_len(image_bytes.len()),
                sha256: Sha256Digest::of(image_bytes),
            }],
        )]);
        let signatures = PackageSignatures {
            metadata: Signature::new(vec![0xaa; 32]).unwrap(),
            payload: Signature::new(vec![0xbb; 32]).unwrap(),
            whole_file: Signature::new(vec![0xcc; 32]).unwrap(),
        };
        let package = Package {
            facts,
            partitions: operations,
            payload_crc32: 0x1234_5678,
            signatures,
            sha256: Sha256Digest::of(&[]),
            size: 0,
            uncompressed_payload: None,
        };
        let images = vec![PayloadImageSource {
            image: PayloadImage {
                partition: system,
                size: to_len(image_bytes.len()),
                sha256: Sha256Digest::of(image_bytes),
            },
            source: Rc::new(MemorySource::new(image_bytes.to_vec())),
        }];
        let mut zip_bytes = Vec::new();
        write_on_threads(&package, images, |bytes| {
            zip_bytes.extend_from_slice(bytes);
        })
        .unwrap();
        zip_bytes
    }

    fn verify_roundtrip(name: &str, compression: Option<&SnapshotCompression>) {
        let folder = TempFolder::new(name);
        let ota_path = folder.path().join("ota.zip");
        let image_bytes = vec![0x42; 4096];
        let system = PartitionName::from_str("system").unwrap();
        let zip_bytes = build_signed_ota_zip(sample_facts(compression.cloned()), &image_bytes);
        fs::write(&ota_path, zip_bytes).unwrap();

        let signed = SignedPackage::read(&ota_path).unwrap();
        assert_eq!(signed.snapshot_compression.as_ref(), compression);

        let mut target_facts = sample_facts(None);
        target_facts.super_partition.as_mut().unwrap().compression =
            signed.snapshot_compression.clone();

        let make_images = || {
            vec![PayloadImageSource {
                image: PayloadImage {
                    partition: system.clone(),
                    size: to_len(image_bytes.len()),
                    sha256: Sha256Digest::of(&image_bytes),
                },
                source: Rc::new(MemorySource::new(image_bytes.clone())),
            }]
        };
        let package = signed.package(target_facts, make_images()).unwrap();
        assert_eq!(
            package
                .facts
                .super_partition
                .as_ref()
                .unwrap()
                .compression
                .as_ref(),
            compression
        );

        let uncompressed = SignedUncompressedPayload::read(&ota_path).unwrap();
        let checked = uncompressed.check(&package.facts, make_images()).unwrap();
        assert!(!checked.metadata_file.is_empty());
    }

    #[test]
    fn verifies_non_vabc_signed_package_and_uncompressed_payload() {
        verify_roundtrip("signed-non-vabc", None);
    }

    #[test]
    fn verifies_vabc_signed_package_and_uncompressed_payload() {
        let system = PartitionName::from_str("system").unwrap();
        verify_roundtrip(
            "signed-vabc",
            Some(&SnapshotCompression {
                enabled: Some(true),
                compression_param: Some("gz".to_owned()),
                cow_version: Some(3),
                feature_set: Some(SnapshotCompressionFeatures {
                    threaded: Some(true),
                    batch_writes: Some(false),
                }),
                compression_factor: Some(4096),
                disable_ublk: Some(true),
                partitions: BTreeMap::from([(
                    system,
                    CowEstimate {
                        cow_size: Some(529_040_532),
                        op_count_max: Some(64),
                    },
                )]),
            }),
        );
    }

    #[test]
    fn rejects_uncompressed_payload_with_mismatched_cow_estimate() {
        let folder = TempFolder::new("signed-vabc-mismatch");
        let compressed_path = folder.path().join("compressed.zip");
        let uncompressed_path = folder.path().join("uncompressed.zip");
        let image_bytes = vec![0x42; 4096];
        let system = PartitionName::from_str("system").unwrap();
        let make_compression = |cow_size| {
            Some(SnapshotCompression {
                enabled: Some(true),
                compression_param: Some("gz".to_owned()),
                cow_version: Some(2),
                feature_set: None,
                compression_factor: Some(4096),
                disable_ublk: Some(true),
                partitions: BTreeMap::from([(
                    system.clone(),
                    CowEstimate {
                        cow_size: Some(cow_size),
                        op_count_max: None,
                    },
                )]),
            })
        };
        fs::write(
            &compressed_path,
            build_signed_ota_zip(sample_facts(make_compression(100)), &image_bytes),
        )
        .unwrap();
        fs::write(
            &uncompressed_path,
            build_signed_ota_zip(sample_facts(make_compression(200)), &image_bytes),
        )
        .unwrap();

        let signed = SignedPackage::read(&compressed_path).unwrap();
        let mut facts = sample_facts(None);
        facts.super_partition.as_mut().unwrap().compression = signed.snapshot_compression.clone();
        let make_images = || {
            vec![PayloadImageSource {
                image: PayloadImage {
                    partition: system.clone(),
                    size: to_len(image_bytes.len()),
                    sha256: Sha256Digest::of(&image_bytes),
                },
                source: Rc::new(MemorySource::new(image_bytes.clone())),
            }]
        };
        let package = signed.package(facts, make_images()).unwrap();

        let uncompressed = SignedUncompressedPayload::read(&uncompressed_path).unwrap();
        let error = uncompressed.check(&package.facts, make_images()).err();
        assert!(matches!(
            error,
            Some(UncompressedPayloadError::Rewrite(failure))
                if matches!(*failure, RewriteFailure::Bytes(_))
        ));
    }
}
