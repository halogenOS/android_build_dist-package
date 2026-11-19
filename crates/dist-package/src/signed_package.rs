// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::io::{self, BufReader, Read};
use std::num::NonZero;
use std::path::Path;
use std::rc::Rc;
use std::str::FromStr;
use std::thread;

use byte_io::{
    ByteSource, READ_PIECE_LEN, Scratch, SliceSource, SourceBody, SourceCursor, SourceError, to_len,
};
use failure_text::REPORT_DEFECT;
use ota_package::{
    APEX_INFO_ENTRY, AVB_PUBLIC_KEY_ENTRY, CARE_MAP_ENTRY, CERTIFICATE_ENTRY, METADATA_PROTO_ENTRY,
    PAYLOAD_ENTRY, PartitionStateError, PayloadImage, PayloadOperations, SignedPayload,
    SignedReadError, chunk_operations, comment_signature, package_entries, read_partition_builds,
    write_on_threads,
};
use release::{
    Base64Bytes, ChunkOperation, InvalidText, OtaCertificate, Package, PackageFacts,
    PackageSignatures, PartitionBuild, PartitionName, Signature,
};
use sha256::{RunningDigest, Sha256Digest};
use zip::result::ZipError;
use zip::{CompressionMethod, ZipArchive};
use zip_records::LONGEST_END_RECORD_LEN;

use crate::error::CommandError;
use crate::files::open_file;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PayloadPartition {
    name: String,
    size: Option<u64>,
    sha256: Option<Sha256Digest>,
}

impl fmt::Display for PayloadPartition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = &self.name;
        match (self.size, self.sha256) {
            (Some(size), Some(sha256)) => {
                write!(f, "{name} of {size} bytes with the SHA-256 {sha256}")
            }
            (Some(size), None) => write!(f, "{name} of {size} bytes without a SHA-256"),
            (None, Some(sha256)) => write!(f, "{name} without a length, with the SHA-256 {sha256}"),
            (None, None) => write!(f, "{name} without a length and a SHA-256"),
        }
    }
}

struct SignedPartition {
    image: PayloadPartition,
    operations: Vec<ChunkOperation>,
}

#[derive(Debug)]
pub(crate) enum PackageDifference {
    Entries {
        written: Vec<String>,
        signed: Vec<String>,
    },
    Partitions {
        written: Vec<String>,
        signed: Vec<String>,
    },
    Partition {
        written: PayloadPartition,
        signed: PayloadPartition,
    },
    Bytes {
        written_sha256: Sha256Digest,
        written_size: u64,
        signed_sha256: Sha256Digest,
        signed_size: u64,
    },
}

impl fmt::Display for PackageDifference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Entries { written, signed } => write!(
                f,
                "the page writes the zip entries {}, and the signed package has {}",
                written.join(", "),
                signed.join(", ")
            ),
            Self::Partitions { written, signed } => write!(
                f,
                "the payload of the page writes the partitions {}, and the payload of the signed \
                 package writes {}",
                written.join(", "),
                signed.join(", ")
            ),
            Self::Partition { written, signed } => write!(
                f,
                "the payload of the page writes {written}, and the payload of the signed package \
                 writes {signed}"
            ),
            Self::Bytes {
                written_sha256,
                written_size,
                signed_sha256,
                signed_size,
            } => write!(
                f,
                "the page writes a package of {written_size} bytes with the SHA-256 \
                 {written_sha256}, and the signed package has {signed_size} bytes with the \
                 SHA-256 {signed_sha256}"
            ),
        }
    }
}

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
        .map_err(SignedPackageError::Read)?;
        let input = BufReader::with_capacity(
            LONGEST_END_RECORD_LEN,
            SourceCursor::new(Rc::clone(package)),
        );
        let mut archive = ZipArchive::new(input).map_err(SignedPackageError::Zip)?;
        let whole_file_signature =
            comment_signature(archive.comment()).map_err(SignedPackageError::Signatures)?;
        let entries = archive
            .file_names_raw()
            .map(|name| String::from_utf8_lossy(name).into_owned())
            .collect();
        let mut certificate = String::new();
        let _certificate_len = archive
            .by_name(CERTIFICATE_ENTRY)
            .map_err(SignedPackageError::Zip)?
            .read_to_string(&mut certificate)
            .map_err(|source| SignedPackageError::Zip(ZipError::Io(source)))?;
        let mut copied_entry = |name| copied_entry(&mut archive, name);
        let (apex_info, care_map, avb_public_key) = (
            copied_entry(APEX_INFO_ENTRY)?,
            copied_entry(CARE_MAP_ENTRY)?,
            copied_entry(AVB_PUBLIC_KEY_ENTRY)?,
        );
        let metadata = copied_entry(METADATA_PROTO_ENTRY)?
            .ok_or(SignedPackageError::Zip(ZipError::FileNotFound))?;
        let partition_builds =
            read_partition_builds(metadata.as_bytes()).map_err(SignedPackageError::Metadata)?;
        let (payload, payload_crc32) = {
            let entry = archive
                .by_name_raw(PAYLOAD_ENTRY.as_bytes())
                .map_err(SignedPackageError::Zip)?;
            if entry.compression() != CompressionMethod::Stored {
                return Err(SignedPackageError::PayloadCompressed);
            }
            let start = entry.data_start().expect(
                "opening an entry reads its local header and with it the start of its data",
            );
            let payload = SliceSource::new(Rc::clone(package), start, entry.compressed_size())
                .map_err(SignedPackageError::Read)?;
            (payload, entry.crc32())
        };
        let SignedPayload {
            manifest,
            metadata_signature,
            payload_signature,
        } = SignedPayload::read(&payload).map_err(SignedPackageError::Signatures)?;
        let partitions = manifest
            .partitions
            .into_iter()
            .map(|update| {
                let operations =
                    chunk_operations(&update).map_err(SignedPackageError::Signatures)?;
                let info = update.new_partition_info.unwrap_or_default();
                let image = PayloadPartition {
                    name: update.partition_name,
                    size: info.size,
                    sha256: info
                        .hash
                        .and_then(|hash| <[u8; 32]>::try_from(hash).ok())
                        .map(Sha256Digest::from),
                };
                Ok(SignedPartition { image, operations })
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            certificate: OtaCertificate::from_str(&certificate)
                .map_err(SignedPackageError::Certificate)?,
            apex_info,
            care_map,
            avb_public_key,
            partition_builds,
            entries,
            partitions,
            payload_crc32,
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
        images: Vec<PayloadImage>,
    ) -> Result<Package, SignedPackageError> {
        self.check_layout(&facts, &images)?;
        let partitions = images
            .iter()
            .map(|image| image.partition.clone())
            .zip(self.partitions.into_iter().map(|signed| signed.operations))
            .collect();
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
        };
        let operations = PayloadOperations::new(images, &package.partitions)
            .map_err(SignedPackageError::Write)?;
        let mut digest = RunningDigest::default();
        let mut written_size = 0;
        let mut shown_percent = None;
        write_on_threads(&package, &operations, compression_workers(), |bytes| {
            digest.update(bytes);
            written_size += to_len(bytes.len());
            let percent = written_size * 100 / package.size.max(1);
            if shown_percent != Some(percent) {
                shown_percent = Some(percent);
                eprint!("\rWriting the OTA package: {percent}%");
            }
        })
        .map_err(SignedPackageError::Write)?;
        eprintln!();
        let written_sha256 = digest.finish();
        if (written_sha256, written_size) != (package.sha256, package.size) {
            return Err(SignedPackageError::Differs(Box::new(
                PackageDifference::Bytes {
                    written_sha256,
                    written_size,
                    signed_sha256: package.sha256,
                    signed_size: package.size,
                },
            )));
        }
        Ok(package)
    }
}

fn compression_workers() -> usize {
    thread::available_parallelism().map_or_else(
        |error| {
            eprintln!(
                "The number of CPUs is unknown ({error}). The payload is compressed on one thread."
            );
            0
        },
        NonZero::get,
    )
}

fn copied_entry<R: Read + io::Seek>(
    archive: &mut ZipArchive<R>,
    name: &str,
) -> Result<Option<Base64Bytes>, SignedPackageError> {
    let mut entry = match archive.by_name(name) {
        Ok(entry) => entry,
        Err(ZipError::FileNotFound) => return Ok(None),
        Err(source) => return Err(SignedPackageError::Zip(source)),
    };
    let mut bytes = Vec::new();
    let _len = entry
        .read_to_end(&mut bytes)
        .map_err(|source| SignedPackageError::Zip(ZipError::Io(source)))?;
    Ok(Some(Base64Bytes::new(bytes)))
}

impl SignedPackage {
    fn check_layout(
        &self,
        facts: &PackageFacts,
        images: &[PayloadImage],
    ) -> Result<(), SignedPackageError> {
        let differs = |difference| Err(SignedPackageError::Differs(Box::new(difference)));
        let entries: Vec<String> = package_entries(facts)
            .into_iter()
            .map(str::to_owned)
            .collect();
        if entries != self.entries {
            return differs(PackageDifference::Entries {
                written: entries,
                signed: self.entries.clone(),
            });
        }
        let partitions: Vec<PayloadPartition> = images
            .iter()
            .map(|image| PayloadPartition {
                name: image.partition.as_str().to_owned(),
                size: Some(image.source.len()),
                sha256: Some(image.sha256),
            })
            .collect();
        let written_names: Vec<String> = partitions
            .iter()
            .map(|partition| partition.name.clone())
            .collect();
        let signed_names: Vec<String> = self
            .partitions
            .iter()
            .map(|partition| partition.image.name.clone())
            .collect();
        if written_names != signed_names {
            return differs(PackageDifference::Partitions {
                written: written_names,
                signed: signed_names,
            });
        }
        match partitions
            .into_iter()
            .zip(&self.partitions)
            .find(|(written, signed)| *written != signed.image)
        {
            Some((written, signed)) => differs(PackageDifference::Partition {
                written,
                signed: signed.image.clone(),
            }),
            None => Ok(()),
        }
    }
}

#[derive(Debug)]
pub(crate) enum SignedPackageError {
    Read(SourceError),
    Zip(ZipError),
    Certificate(InvalidText),
    Metadata(PartitionStateError),
    PayloadCompressed,
    Signatures(SignedReadError),
    Write(ota_package::PackageError),
    Differs(Box<PackageDifference>),
}

impl SignedPackageError {
    pub(crate) fn next_step(&self) -> &'static str {
        match self {
            Self::Read(_)
            | Self::Zip(_)
            | Self::Certificate(_)
            | Self::Metadata(_)
            | Self::PayloadCompressed
            | Self::Signatures(_) => {
                "Give --ota-package the OTA package signed by the signing run that wrote the \
                 target-files directory, then run the command again."
            }
            Self::Write(_) | Self::Differs(_) => REPORT_DEFECT,
        }
    }
}

impl fmt::Display for SignedPackageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(source) => write!(f, "it cannot be read: {source}"),
            Self::Zip(source) => write!(f, "it is not an OTA package: {source}"),
            Self::Certificate(source) => write!(f, "{CERTIFICATE_ENTRY}: {source}"),
            Self::Metadata(source) => write!(f, "{METADATA_PROTO_ENTRY}: {source}"),
            Self::PayloadCompressed => write!(f, "{PAYLOAD_ENTRY} is compressed"),
            Self::Signatures(source) => source.fmt(f),
            Self::Write(source) => {
                write!(f, "the package of the page cannot be written: {source}")
            }
            Self::Differs(difference) => {
                write!(f, "{difference}, so the signatures do not apply")
            }
        }
    }
}

impl Error for SignedPackageError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Read(source) => Some(source),
            Self::Zip(source) => Some(source),
            Self::Certificate(source) => Some(source),
            Self::Metadata(source) => Some(source),
            Self::Signatures(source) => Some(source),
            Self::Write(source) => Some(source),
            Self::PayloadCompressed | Self::Differs(_) => None,
        }
    }
}
