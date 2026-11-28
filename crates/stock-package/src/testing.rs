// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::io::{Cursor, Write};

use byte_io::to_len;
pub use fs_read::testing::erofs_compressed::FILE_NAME;
use fs_read::testing::erofs_compressed::{self, CompressedImage, Head, IndexKind, Stored};
use prost::Message;
use sha256::Sha256Digest;
use update_metadata::install_operation::Type;
use update_metadata::{
    DeltaArchiveManifest, Extent, FULL_PAYLOAD_MINOR_VERSION, InstallOperation, PAYLOAD_ENTRY,
    PartitionInfo, PartitionUpdate, PayloadHeader,
};
use zip::CompressionMethod;
use zip::write::{SimpleFileOptions, ZipWriter};

/// The partition of the test package.
pub const PARTITION: &str = "system";

/// The block size of the test package.
pub const BLOCK: usize = 4096;

const SIGNATURE: &[u8] = b"metadata signature";

/// The bytes of the file of the test image: more than 3 blocks of a repeating count.
#[must_use]
pub fn file_content() -> Vec<u8> {
    (0..=250).cycle().take(3 * BLOCK + 100).collect()
}

/// An EROFS image with [`file_content`] as the file [`FILE_NAME`].
#[must_use]
pub fn erofs_image() -> Vec<u8> {
    let content = file_content();
    let mut image = CompressedImage::new(to_len(content.len()), IndexKind::Full);
    for (n, block) in content.chunks(BLOCK).enumerate() {
        image.extents.push(erofs_compressed::Extent {
            start: to_len(n * BLOCK),
            head: Head::Plain,
            stored: n,
        });
        image.stored.push(Stored::plain(block.to_vec(), 1));
    }
    image.build()
}

fn payload(image: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    let operations = image
        .chunks(BLOCK)
        .enumerate()
        .filter(|(_, bytes)| bytes.iter().any(|&byte| byte != 0))
        .map(|(block, bytes)| {
            let operation = InstallOperation {
                r#type: Type::Replace.into(),
                data_offset: Some(to_len(data.len())),
                data_length: Some(to_len(bytes.len())),
                dst_extents: vec![Extent {
                    start_block: Some(to_len(block)),
                    num_blocks: Some(1),
                }],
                data_sha256_hash: Some(Sha256Digest::of(bytes).as_bytes().to_vec()),
            };
            data.extend_from_slice(bytes);
            operation
        })
        .collect();
    let manifest = DeltaArchiveManifest {
        block_size: Some(u32::try_from(BLOCK).expect("4096 fits a u32")),
        minor_version: Some(FULL_PAYLOAD_MINOR_VERSION),
        partitions: vec![PartitionUpdate {
            partition_name: PARTITION.to_owned(),
            new_partition_info: Some(PartitionInfo {
                size: Some(to_len(image.len())),
                ..PartitionInfo::default()
            }),
            operations,
            ..PartitionUpdate::default()
        }],
        ..DeltaArchiveManifest::default()
    }
    .encode_to_vec();
    let mut payload = PayloadHeader {
        manifest_len: to_len(manifest.len()),
        metadata_signature_len: u32::try_from(SIGNATURE.len())
            .expect("the signature is a few bytes"),
    }
    .to_bytes()
    .to_vec();
    payload.extend_from_slice(&manifest);
    payload.extend_from_slice(SIGNATURE);
    payload.extend_from_slice(&data);
    payload
}

/// A full stock OTA package whose partition [`PARTITION`] contains an erofs image with the file
/// [`FILE_NAME`] of the content [`file_content`].
///
/// # Panics
///
/// Panics when the zip archive cannot be written in memory.
#[must_use]
pub fn package() -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    writer.start_file(PAYLOAD_ENTRY, stored).unwrap();
    writer.write_all(&payload(&erofs_image())).unwrap();
    writer.finish().unwrap().into_inner()
}
