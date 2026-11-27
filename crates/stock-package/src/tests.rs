// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::cell::Cell;
use std::rc::Rc;

use byte_io::testing::RecordingSource;
use byte_io::{ByteSource, MemorySource, SourceError, to_len};
use sha256::Sha256Digest;
use update_metadata::install_operation::Type;
use update_metadata::{Extent, InstallOperation, PartitionInfo, PartitionUpdate};

use crate::partition::PartitionImage;
use crate::testing::{BLOCK, FILE_NAME, PARTITION, file_content, package};
use crate::{CopyFileError, PackageError, PackageFiles};

fn copy_file(
    files: &mut PackageFiles,
    sha256: Sha256Digest,
    sink: &mut Vec<u8>,
) -> Result<u64, CopyFileError> {
    let file = files.find_file(PARTITION, FILE_NAME)?;
    files.copy_found_file(&file, sha256, sink)
}

struct CountedReads {
    package: MemorySource,
    reads: Cell<u32>,
}

impl ByteSource for CountedReads {
    fn len(&self) -> u64 {
        self.package.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), SourceError> {
        self.reads.set(self.reads.get() + 1);
        self.package.read_at(offset, buf)
    }

    fn read_up_to(&self, offset: u64, len: u64) -> Result<Vec<u8>, SourceError> {
        self.reads.set(self.reads.get() + 1);
        self.package.read_up_to(offset, len)
    }
}

#[test]
fn opening_reads_the_tail_of_the_zip_archive_once() {
    let package = Rc::new(CountedReads {
        package: MemorySource::new(package()),
        reads: Cell::new(0),
    });
    let _opened = PackageFiles::open(package.clone()).unwrap();
    assert_eq!(package.reads.get(), 3);
}

#[test]
fn a_file_of_a_partition_is_copied_from_the_package() {
    let mut package = PackageFiles::open(Rc::new(MemorySource::new(package()))).unwrap();
    let content = file_content();
    let mut copied = Vec::new();

    let copied_len = copy_file(&mut package, Sha256Digest::of(&content), &mut copied).unwrap();

    assert_eq!(copied, content);
    assert_eq!(copied_len, to_len(content.len()));
}

#[test]
fn a_file_copies_from_the_bytes_that_its_lookup_read_and_its_package_ranges() {
    let package = Rc::new(RecordingSource::new(package()));
    let package_source = Rc::clone(&package);
    let mut files = PackageFiles::open(package_source).unwrap();
    let file = files.find_file(PARTITION, FILE_NAME).unwrap();
    let mut held = file.package_ranges().to_vec();
    held.extend(package.reads());
    let looked_up = package.read_count();
    let content = file_content();

    let _copied: u64 = files
        .copy_found_file(&file, Sha256Digest::of(&content), &mut Vec::new())
        .unwrap();

    for read in &package.reads()[looked_up..] {
        assert!(
            held.iter()
                .any(|range| range.start <= read.start && read.end <= range.end),
            "{read:?} lies in none of {held:?}"
        );
    }
}

#[test]
fn a_copied_file_whose_digest_differs_fails() {
    let mut package = PackageFiles::open(Rc::new(MemorySource::new(package()))).unwrap();

    let copied = copy_file(&mut package, Sha256Digest::of(b"other"), &mut Vec::new());

    assert!(matches!(
        copied,
        Err(CopyFileError::Package(error)) if matches!(*error, PackageError::FileMismatch { .. })
    ));
}

fn partition_of_one_block(data: &[u8]) -> PartitionImage {
    let update = PartitionUpdate {
        partition_name: PARTITION.to_owned(),
        new_partition_info: Some(PartitionInfo {
            size: Some(to_len(BLOCK)),
            ..PartitionInfo::default()
        }),
        operations: vec![InstallOperation {
            r#type: Type::Replace.into(),
            data_offset: Some(0),
            data_length: Some(to_len(data.len())),
            dst_extents: vec![Extent {
                start_block: Some(0),
                num_blocks: Some(1),
            }],
            data_sha256_hash: Some(Sha256Digest::of(data).as_bytes().to_vec()),
        }],
        ..PartitionUpdate::default()
    };
    let payload = Rc::new(MemorySource::new(data.to_vec()));
    PartitionImage::new(payload, 0, to_len(BLOCK), &update).unwrap()
}

#[test]
fn a_block_that_its_operation_fills_in_part_ends_in_zeros() {
    let data = [7; 100];
    let mut block = [1; BLOCK];

    partition_of_one_block(&data)
        .read_at(0, &mut block)
        .unwrap();

    assert_eq!(block[..data.len()], data);
    assert!(block[data.len()..].iter().all(|&byte| byte == 0));
}

#[test]
fn a_read_past_the_data_of_an_operation_gives_zeros() {
    let mut tail = [1; 50];

    partition_of_one_block(&[7; 100])
        .read_at(200, &mut tail)
        .unwrap();

    assert_eq!(tail, [0; 50]);
}
