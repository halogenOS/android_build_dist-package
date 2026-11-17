// SPDX-License-Identifier: GPL-3.0-or-later

use std::ops::Range;
use std::rc::Rc;

use fs_read::testing::RecordingSource;
use fs_read::walk_with_metadata;

use crate::erofs_image::{
    erofs_with_large_file, metadata_block, shared_attribute_area, synthetic_erofs,
};
use crate::ext4_image::{
    FAR_APART_FILES, far_apart_content_ranges, far_apart_ext4,
    far_apart_ext4_with_shared_attributes,
};

const CONTENT_BLOCKS: usize = 4096;

fn source_range(range: &Range<usize>) -> Range<u64> {
    range.start as u64..range.end as u64
}

fn reads_overlapping(source: &RecordingSource, area: &Range<usize>) -> Vec<Range<u64>> {
    let area = source_range(area);
    source
        .reads()
        .into_iter()
        .filter(|read| read.start < area.end && area.start < read.end)
        .collect()
}

fn reads_of(source: &RecordingSource, block: &Range<usize>) -> usize {
    let block = source_range(block);
    source
        .reads()
        .into_iter()
        .filter(|read| *read == block)
        .count()
}

#[test]
fn the_walk_with_metadata_of_an_ext4_image_reads_none_of_the_content_of_its_files() {
    let source = Rc::new(RecordingSource::new(far_apart_ext4().bytes));

    let walked = walk_with_metadata(Rc::<RecordingSource>::clone(&source)).unwrap();

    assert_eq!(walked.entries.len(), FAR_APART_FILES.len());
    for content in far_apart_content_ranges() {
        assert_eq!(
            source.bytes_read_of(&source_range(&content), 0),
            0,
            "the walk read the content at {content:?}"
        );
    }
}

#[test]
fn the_walk_with_metadata_of_an_erofs_image_reads_none_of_the_content_of_its_file() {
    let (image, content) = erofs_with_large_file(CONTENT_BLOCKS);
    let source = Rc::new(RecordingSource::new(image));

    let walked = walk_with_metadata(Rc::<RecordingSource>::clone(&source)).unwrap();

    assert!(!walked.entries.is_empty(), "the walk yields the files");
    assert_eq!(
        source.bytes_read_of(&source_range(&content), 0),
        0,
        "the walk read the content at {content:?}"
    );
}

#[test]
fn ext4_inodes_that_share_an_attribute_block_read_it_once_and_as_one_block() {
    let (image, block) = far_apart_ext4_with_shared_attributes();
    let source = Rc::new(RecordingSource::new(image.bytes));

    let walked = walk_with_metadata(Rc::<RecordingSource>::clone(&source)).unwrap();

    assert_eq!(walked.entries.len(), FAR_APART_FILES.len());
    assert_eq!(reads_overlapping(&source, &block), [source_range(&block)]);
}

#[test]
fn an_erofs_walk_reads_its_metadata_block_and_its_shared_attribute_area_once_each() {
    let source = Rc::new(RecordingSource::new(synthetic_erofs()));

    let walked = walk_with_metadata(Rc::<RecordingSource>::clone(&source)).unwrap();

    assert!(!walked.entries.is_empty(), "the walk yields the files");
    assert_eq!(reads_of(&source, &metadata_block()), 1);
    let shared = shared_attribute_area();
    assert_eq!(reads_overlapping(&source, &shared), [source_range(&shared)]);
}
