// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::borrow::Cow;
use std::collections::BTreeMap;

use byte_io::to_len;
use release::{ChunkOperation, Package, PackageFacts, PartitionName};
use sha256::{RunningDigest, Sha256Digest};
use zlib_deflate::{Level, deflate};

use crate::PackageError;
use crate::layout::{EntryPlaces, EntryShape, entry_order, metadata_listing_itself};
use crate::names::{
    APEX_INFO_ENTRY, AVB_PUBLIC_KEY_ENTRY, CARE_MAP_ENTRY, CERTIFICATE_ENTRY, METADATA_ENTRY,
    METADATA_PROTO_ENTRY, PAYLOAD_ENTRY, PROPERTIES_ENTRY,
};
use crate::payload::{ListedChunk, Payload, PayloadChunk, PayloadImageSource, PayloadOperations};
use crate::properties::PayloadProperties;
use crate::worker_pool::{available_workers, map_in_order_on_workers};
use crate::zip::{END_RECORD, Entry, Method, central_directory};

pub(crate) const FOOTER_LEN: usize = 6;
pub(crate) const FOOTER_MARK: [u8; 2] = [0xff, 0xff];
const COMMENT_START: &[u8] = b"signed by SignApk\0";

/// A signed OTA package in three parts: the bytes before the operation data of its payload, the
/// operation data that the caller adds chunk by chunk, and the bytes after it.
pub struct OtaPackage<'a> {
    head: Vec<u8>,
    payload_tail: Vec<u8>,
    payload_digest: RunningDigest,
    properties: PayloadProperties,
    places: EntryPlaces,
    known_after_payload: Vec<KnownEntry<'a>>,
    entries: Vec<Entry>,
    comment: Vec<u8>,
}

impl<'a> OtaPackage<'a> {
    /// The parts of the OTA package that `package` describes, around the operation data of
    /// `operations`.
    ///
    /// # Errors
    ///
    /// Fails when the APEX info of `package` cannot be decoded, or when the payload or the zip
    /// archive of the package cannot be laid out with the lengths of the signatures in `package`.
    pub fn new(
        package: &'a Package,
        operations: &PayloadOperations<'_>,
    ) -> Result<Self, PackageError> {
        let facts = &package.facts;
        let framing = Payload::framing_for(
            facts,
            operations,
            package.signatures.metadata.as_bytes(),
            package.signatures.payload.as_bytes(),
        )?;
        let comment = signature_comment(package.signatures.whole_file.as_bytes())?;
        let properties = PayloadProperties {
            payload_len: framing.size,
            metadata_digest: Sha256Digest::of(framing.header_and_manifest()),
            metadata_len: to_len(framing.header_and_manifest().len()),
        };
        let copied = copied_entries(facts);
        let certificate = facts.ota_certificate.as_str().as_bytes();
        let deflated_certificate = deflate(certificate, Level::Six);
        let shapes: Vec<EntryShape> = copied
            .iter()
            .map(|&(name, bytes)| EntryShape::stored(name, to_len(bytes.len())))
            .chain([
                EntryShape::stored(PAYLOAD_ENTRY, framing.size),
                EntryShape::stored(PROPERTIES_ENTRY, properties.len()),
                EntryShape {
                    name: CERTIFICATE_ENTRY,
                    size: to_len(certificate.len()),
                    method: Method::Deflated {
                        compressed_len: to_len(deflated_certificate.len()),
                    },
                },
            ])
            .collect();
        let (metadata, places) =
            metadata_listing_itself(facts, &shapes, to_len(framing.head.len()))?;
        let mut known: Vec<KnownEntry<'a>> = copied
            .into_iter()
            .map(|(name, bytes)| KnownEntry {
                name,
                data: Cow::Borrowed(bytes),
                crc: crc32fast::hash(bytes),
            })
            .collect();
        known.extend([
            KnownEntry {
                name: METADATA_ENTRY,
                crc: crc32fast::hash(&metadata.text),
                data: Cow::Owned(metadata.text),
            },
            KnownEntry {
                name: METADATA_PROTO_ENTRY,
                crc: crc32fast::hash(&metadata.proto),
                data: Cow::Owned(metadata.proto),
            },
            KnownEntry {
                name: CERTIFICATE_ENTRY,
                data: Cow::Owned(deflated_certificate),
                crc: crc32fast::hash(certificate),
            },
        ]);
        let mut head = Vec::new();
        let mut entries = Vec::new();
        for name in places.names().take_while(|&name| name != PAYLOAD_ENTRY) {
            let known_entry = take_known(&mut known, name);
            let entry = places.entry(name, known_entry.crc);
            head.extend(entry_in_file(&entry, &known_entry.data));
            entries.push(entry);
        }
        let payload_entry = places.entry(PAYLOAD_ENTRY, package.payload_crc32);
        head.extend(payload_entry.local_header());
        entries.push(payload_entry);
        head.extend(&framing.head);
        let mut payload_digest = RunningDigest::default();
        payload_digest.update(&framing.head);
        Ok(Self {
            head,
            payload_tail: framing.tail,
            payload_digest,
            properties,
            places,
            known_after_payload: known,
            entries,
            comment,
        })
    }

    /// The bytes of the package before the operation data of its payload.
    #[must_use]
    pub fn head(&self) -> &[u8] {
        &self.head
    }

    /// Adds the operation data `data` for `chunk` to the payload.
    ///
    /// # Errors
    ///
    /// Fails when `data` has another length or SHA-256 than the operation listed by `chunk`.
    pub fn take_data(&mut self, chunk: ListedChunk<'_>, data: &[u8]) -> Result<(), PackageError> {
        chunk.check(data)?;
        self.take_checked_data(data);
        Ok(())
    }

    fn take_checked_data(&mut self, data: &[u8]) {
        self.payload_digest.update(data);
    }

    /// The bytes of the package after the operation data of its payload. They contain the digest
    /// of the data added with `take_data`, so they are taken once the data of every chunk is added.
    #[must_use]
    pub fn tail(mut self) -> Vec<u8> {
        self.payload_digest.update(&self.payload_tail);
        let properties = self.properties.text(&self.payload_digest.finish());
        let names: Vec<&'static str> = self
            .places
            .names()
            .skip_while(|&name| name != PAYLOAD_ENTRY)
            .skip(1)
            .collect();
        let mut tail = self.payload_tail;
        for name in names {
            let known_entry = if name == PROPERTIES_ENTRY {
                KnownEntry {
                    name,
                    crc: crc32fast::hash(&properties),
                    data: Cow::Borrowed(properties.as_slice()),
                }
            } else {
                take_known(&mut self.known_after_payload, name)
            };
            let entry = self.places.entry(name, known_entry.crc);
            tail.extend(entry_in_file(&entry, &known_entry.data));
            self.entries.push(entry);
        }
        tail.extend(central_directory(&self.entries, self.places.end));
        tail.extend(self.comment);
        tail
    }
}

/// Writes the OTA package to `out` in order. Worker threads build the operation data from
/// `images`.
///
/// # Errors
///
/// Fails when the operations for `images` do not match the partitions of `package`, as
/// `PayloadOperations::new` does, when the source of an image has another length than the image,
/// when the package cannot be laid out, as `OtaPackage::new` does, when a chunk cannot be read or
/// compressed, or when the data of a chunk differs from the operation that lists it.
pub fn write_on_threads(
    package: &Package,
    images: Vec<PayloadImageSource>,
    mut out: impl FnMut(&[u8]),
) -> Result<(), PackageError> {
    let ota_package = write_framed_on_threads(
        &package.partitions,
        images,
        |operations| OtaPackage::new(package, operations),
        OtaPackage::head,
        OtaPackage::take_checked_data,
        &mut out,
    )?;
    out(&ota_package.tail());
    Ok(())
}

/// Builds `frame` for the operations made from `images` and writes the bytes `head` gives to
/// `out`. Worker threads then build and check the operation data from `images`, which goes to
/// `take_checked` and to `out` in order. Returns `frame`.
pub(crate) fn write_framed_on_threads<F>(
    partitions: &BTreeMap<PartitionName, Vec<ChunkOperation>>,
    images: Vec<PayloadImageSource>,
    frame: impl FnOnce(&PayloadOperations<'_>) -> Result<F, PackageError>,
    head: impl for<'f> Fn(&'f F) -> &'f [u8],
    mut take_checked: impl FnMut(&mut F, &[u8]),
    mut out: impl FnMut(&[u8]),
) -> Result<F, PackageError> {
    let (images, sources): (Vec<_>, Vec<_>) = images
        .into_iter()
        .map(|PayloadImageSource { image, source }| (image, source))
        .unzip();
    let operations = PayloadOperations::new(images, partitions)?;
    let chunks = operations
        .partitions()
        .zip(&sources)
        .map(|(partition, source)| partition.chunks(source.as_ref()))
        .collect::<Result<Vec<_>, _>>()?;
    let mut frame = frame(&operations)?;
    out(head(&frame));
    map_in_order_on_workers(
        available_workers(),
        chunks.into_iter().flatten(),
        PayloadChunk::into_checked_operation_data,
        |operation_data| {
            let data = operation_data?;
            take_checked(&mut frame, &data);
            out(&data);
            Ok(())
        },
    )?;
    Ok(frame)
}

/// The names of the entries of the OTA package of `facts`, in the order in which they lie in the
/// package.
#[must_use]
pub fn package_entries(facts: &PackageFacts) -> Vec<&'static str> {
    let shapes: Vec<EntryShape> = [METADATA_ENTRY, METADATA_PROTO_ENTRY]
        .into_iter()
        .chain(copied_entries(facts).into_iter().map(|(name, _)| name))
        .chain([PAYLOAD_ENTRY, PROPERTIES_ENTRY])
        .map(|name| EntryShape::stored(name, 0))
        .chain([EntryShape {
            name: CERTIFICATE_ENTRY,
            size: 0,
            method: Method::Deflated { compressed_len: 0 },
        }])
        .collect();
    entry_order(shapes)
}

fn copied_entries(facts: &PackageFacts) -> Vec<(&'static str, &[u8])> {
    [
        (APEX_INFO_ENTRY, &facts.apex_info),
        (CARE_MAP_ENTRY, &facts.care_map),
        (AVB_PUBLIC_KEY_ENTRY, &facts.avb_public_key),
    ]
    .into_iter()
    .filter_map(|(name, bytes)| Some((name, bytes.as_ref()?.as_bytes())))
    .collect()
}

struct KnownEntry<'a> {
    name: &'static str,
    data: Cow<'a, [u8]>,
    crc: u32,
}

fn take_known<'a>(known: &mut Vec<KnownEntry<'a>>, name: &str) -> KnownEntry<'a> {
    let index = known
        .iter()
        .position(|entry| entry.name == name)
        .expect("every entry besides the payload and its properties is known");
    known.swap_remove(index)
}

fn entry_in_file(entry: &Entry, data: &[u8]) -> Vec<u8> {
    [
        entry.local_header().as_slice(),
        data,
        &entry.data_descriptor(),
    ]
    .concat()
}

fn signature_comment(whole_file_signature: &[u8]) -> Result<Vec<u8>, PackageError> {
    let too_long = || PackageError::SignatureTooLong {
        len: whole_file_signature.len(),
    };
    let signature_start =
        u16::try_from(whole_file_signature.len() + FOOTER_LEN).map_err(|_| too_long())?;
    let comment_len = u16::try_from(COMMENT_START.len() + usize::from(signature_start))
        .map_err(|_| too_long())?;
    let comment = [
        COMMENT_START,
        whole_file_signature,
        &signature_start.to_le_bytes(),
        &FOOTER_MARK,
        &comment_len.to_le_bytes(),
    ]
    .concat();
    if comment
        .windows(4)
        .any(|window| window == END_RECORD.to_le_bytes())
    {
        return Err(PackageError::EndRecordInComment);
    }
    Ok([comment_len.to_le_bytes().as_slice(), &comment].concat())
}
