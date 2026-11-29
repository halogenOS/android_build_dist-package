// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::ops::RangeInclusive;
use std::rc::Rc;

use byte_io::{read_all, to_len};
use fs_read::testing::{RecordingSource, source_of};
use fs_read::{ImageFile, ImageFiles, InodeNumber};

use crate::erofs_image::{self, erofs_with_large_file, synthetic_erofs};
use crate::ext4_image::{
    self, EMPTY_FILE_NAME, EMPTY_INODE, FAR_APART_FILES, FRAGMENTED_FILE_NAME, FRAGMENTED_INODE,
    INLINE_INODE, MAPPED_FILE_NAME, MAPPED_INODE, block_map_ext4, far_apart_content_ranges,
    far_apart_ext4, fragmented_ext4, inline_ext4, synthetic_ext4, wide_ext4,
};
use crate::support::{BLOCK, source_range};

fn file_at(files: &ImageFiles, path: &str) -> ImageFile {
    files.file(path).unwrap().expect("the image has the file")
}

fn ext4_inode(number: u32) -> InodeNumber {
    InodeNumber::new(u64::from(number))
}

fn bytes_by_inode(files: &ImageFiles, inode: InodeNumber) -> Vec<u8> {
    let file = files
        .file_by_inode(inode)
        .unwrap()
        .expect("the inode is a regular file");
    read_all(file.body.as_ref()).unwrap()
}

fn assert_same_bytes_by_inode(image: Vec<u8>, path: &str) {
    let files = ImageFiles::open(source_of(image)).unwrap();
    let by_path = file_at(&files, path);
    assert_eq!(
        bytes_by_inode(&files, by_path.inode()),
        read_all(by_path.body.as_ref()).unwrap(),
        "{path}"
    );
}

fn inclusive(start: usize, end: usize) -> RangeInclusive<u64> {
    to_len(start)..=to_len(end) - 1
}

#[test]
fn an_ext4_file_opened_by_its_inode_has_the_bytes_of_the_file_at_its_path() {
    assert_same_bytes_by_inode(synthetic_ext4().bytes, "bin/cnd");
    assert_same_bytes_by_inode(wide_ext4().bytes, "wide/last");
    let (name, _, _) = FAR_APART_FILES[1];
    assert_same_bytes_by_inode(far_apart_ext4().bytes, name);
}

#[test]
fn a_fragmented_ext4_file_opened_by_its_inode_reads_its_hole_as_zeros() {
    let fragmented = fragmented_ext4();
    let files = ImageFiles::open(source_of(fragmented.image.bytes)).unwrap();

    assert_eq!(
        bytes_by_inode(&files, ext4_inode(FRAGMENTED_INODE)),
        fragmented.content
    );
    assert_eq!(
        read_all(file_at(&files, FRAGMENTED_FILE_NAME).body.as_ref()).unwrap(),
        fragmented.content
    );
    assert_eq!(bytes_by_inode(&files, ext4_inode(EMPTY_INODE)), b"");
}

#[test]
fn an_erofs_file_opened_by_its_inode_has_the_bytes_of_the_file_at_its_path() {
    assert_same_bytes_by_inode(synthetic_erofs(), "cnd");
}

#[test]
fn an_ext4_inode_that_is_no_regular_file_opens_no_file() {
    let image = synthetic_ext4();
    let past_the_count = image.inode_count() + 1;
    let files = ImageFiles::open(source_of(image.bytes)).unwrap();

    for inode in [
        0,
        u64::from(ext4_image::ROOT_INODE),
        u64::from(ext4_image::BIN_INODE),
        u64::from(ext4_image::LINK_INODE),
        u64::from(ext4_image::FIFO_INODE),
        u64::from(past_the_count),
        u64::from(u32::MAX) + 1,
    ] {
        let opened = files.file_by_inode(InodeNumber::new(inode)).unwrap();
        assert!(opened.is_none(), "{inode}");
    }
}

#[test]
fn an_erofs_inode_that_is_no_regular_file_opens_no_file() {
    let files = ImageFiles::open(source_of(synthetic_erofs())).unwrap();

    for inode in [erofs_image::ROOT_NID, erofs_image::LINK_NID] {
        let opened = files.file_by_inode(InodeNumber::new(inode)).unwrap();
        assert!(opened.is_none(), "{inode}");
    }
}

#[test]
fn opening_an_ext4_file_by_its_inode_reads_no_directory() {
    let image = synthetic_ext4();
    let block_size = image.layout.block_size;
    let directories = [ext4_image::ROOT_DIR_BLOCK, ext4_image::BIN_DIR_BLOCK].map(|block| {
        let at = image.block_offset(block);
        source_range(&(at..at + block_size))
    });
    let inode = file_at(
        &ImageFiles::open(source_of(image.bytes.clone())).unwrap(),
        "bin/cnd",
    )
    .inode();
    let recording = Rc::new(RecordingSource::new(image.bytes));
    let files = ImageFiles::open(Rc::<RecordingSource>::clone(&recording)).unwrap();
    let reads_of_the_open = recording.read_count();

    assert_eq!(bytes_by_inode(&files, inode), ext4_image::CND_CONTENT);
    for directory in &directories {
        assert_eq!(recording.bytes_read_of(directory, reads_of_the_open), 0);
    }
}

#[test]
fn opening_an_erofs_file_by_its_inode_reads_no_directory() {
    let image = synthetic_erofs();
    let directory_at = erofs_image::root_dirent_at(0);
    let directory = source_range(&(directory_at..directory_at + BLOCK));
    let inode = file_at(&ImageFiles::open(source_of(image.clone())).unwrap(), "cnd").inode();
    let recording = Rc::new(RecordingSource::new(image));
    let files = ImageFiles::open(Rc::<RecordingSource>::clone(&recording)).unwrap();
    let reads_of_the_open = recording.read_count();

    assert_eq!(bytes_by_inode(&files, inode), erofs_image::CND_CONTENT);
    assert_eq!(recording.bytes_read_of(&directory, reads_of_the_open), 0);
}

#[test]
fn the_span_of_an_ext4_file_runs_from_its_inode_to_its_last_data_byte() {
    let image = far_apart_ext4();
    let (name, inode, _) = FAR_APART_FILES[1];
    let data = &far_apart_content_ranges()[1];
    let inode_at = image.inode_offset(inode);
    let files = ImageFiles::open(source_of(image.bytes)).unwrap();

    assert_eq!(
        file_at(&files, name).span().unwrap(),
        inclusive(inode_at, data.end)
    );
}

#[test]
fn the_span_of_a_fragmented_ext4_file_holds_its_extent_leaf_after_its_data() {
    let fragmented = fragmented_ext4();
    let inode_at = fragmented.image.inode_offset(FRAGMENTED_INODE);
    let files = ImageFiles::open(source_of(fragmented.image.bytes)).unwrap();

    assert_eq!(
        file_at(&files, FRAGMENTED_FILE_NAME).span().unwrap(),
        inclusive(inode_at, fragmented.leaf.end)
    );
}

#[test]
fn the_span_of_an_ext4_file_without_stored_bytes_is_its_inode() {
    let fragmented = fragmented_ext4();
    let inode_at = fragmented.image.inode_offset(EMPTY_INODE);
    let inode_size = fragmented.image.layout.inode_size;
    let files = ImageFiles::open(source_of(fragmented.image.bytes)).unwrap();

    assert_eq!(
        file_at(&files, EMPTY_FILE_NAME).span().unwrap(),
        inclusive(inode_at, inode_at + inode_size)
    );
}

#[test]
fn the_span_of_an_erofs_file_runs_from_its_inode_to_its_last_data_byte() {
    let (image, data) = erofs_with_large_file(3);
    let files = ImageFiles::open(source_of(image)).unwrap();
    let file = file_at(&files, "cnd");
    let inode_at = erofs_image::inode_at(file.inode().get());

    assert_eq!(file.span().unwrap(), inclusive(inode_at, data.end));
}

#[test]
fn a_file_opened_by_its_inode_has_the_span_of_the_file_at_its_path() {
    let (name, inode, _) = FAR_APART_FILES[1];
    let files = ImageFiles::open(source_of(far_apart_ext4().bytes)).unwrap();
    let by_inode = files.file_by_inode(ext4_inode(inode)).unwrap().unwrap();

    assert_eq!(by_inode.inode(), ext4_inode(inode));
    assert_eq!(
        by_inode.span().unwrap(),
        file_at(&files, name).span().unwrap()
    );
}

#[test]
fn an_ext4_file_in_a_block_map_opened_by_its_inode_has_the_bytes_of_the_file_at_its_path() {
    let mapped = block_map_ext4();
    let files = ImageFiles::open(source_of(mapped.image.bytes)).unwrap();

    assert_eq!(
        bytes_by_inode(&files, ext4_inode(MAPPED_INODE)),
        mapped.content
    );
    assert_eq!(
        read_all(file_at(&files, MAPPED_FILE_NAME).body.as_ref()).unwrap(),
        mapped.content
    );
}

#[test]
fn the_span_of_an_ext4_file_in_a_block_map_holds_its_indirect_block_after_its_data() {
    let mapped = block_map_ext4();
    let inode_at = mapped.image.inode_offset(MAPPED_INODE);
    let files = ImageFiles::open(source_of(mapped.image.bytes)).unwrap();

    assert_eq!(
        file_at(&files, MAPPED_FILE_NAME).span().unwrap(),
        inclusive(inode_at, mapped.indirect.end)
    );
}

#[test]
fn an_ext4_file_stored_in_its_inode_opens_by_its_inode_with_the_bytes_of_its_attribute() {
    let (image, content) = inline_ext4();
    let files = ImageFiles::open(source_of(image.bytes)).unwrap();

    assert_eq!(bytes_by_inode(&files, ext4_inode(INLINE_INODE)), content);
}

#[test]
fn a_freed_ext4_inode_opens_no_file() {
    let mut image = synthetic_ext4();
    let inode = file_at(
        &ImageFiles::open(source_of(image.bytes.clone())).unwrap(),
        "bin/cnd",
    )
    .inode();
    image.set_links_count(u32::try_from(inode.get()).unwrap(), 0);
    let files = ImageFiles::open(source_of(image.bytes)).unwrap();

    assert!(files.file_by_inode(inode).unwrap().is_none());
}

#[test]
fn an_erofs_inode_past_the_end_of_the_image_opens_no_file() {
    let image = synthetic_erofs();
    let past_the_end = to_len(image.len());
    let files = ImageFiles::open(source_of(image)).unwrap();

    for inode in [past_the_end, u64::MAX] {
        let opened = files.file_by_inode(InodeNumber::new(inode)).unwrap();
        assert!(opened.is_none(), "{inode}");
    }
}
