// SPDX-License-Identifier: GPL-3.0-or-later

use fs_read::ImageFiles;
use fs_read::testing::erofs_compressed::{FILE_NAME, Head, IndexKind};
use fs_read::testing::erofs_image::BLOCK;
use fs_read::testing::{read_runs, source_of};

use super::{File, assert_both_read_as, assert_read_as, assert_same_bytes, small_file};

const BOTH_INDEXES: [IndexKind; 2] = [IndexKind::Full, IndexKind::Compact];

const XATTR_ICOUNTS: [u16; 4] = [0, 2, 3, 8];
const SPANS: [usize; 5] = [1, 2, 1, 1, 3];
const CLUSTERS: usize = 71;
const LAST_CLUSTER_LEN: usize = 1234;

fn spanning_file() -> File {
    let size = (CLUSTERS - 1) * BLOCK + LAST_CLUSTER_LEN;
    let mut file = File::new(IndexKind::Compact);
    let mut start = 0;
    for span in SPANS.into_iter().cycle() {
        if start == size {
            break;
        }
        let len = (span * BLOCK).min(size - start);
        file.repeating(len, 1);
        start += len;
    }
    file
}

#[test]
fn a_compact_index_is_read_at_every_start_modulo_32() {
    let mut phases = Vec::new();
    for extended in [false, true] {
        for xattr_icount in XATTR_ICOUNTS {
            let mut file = spanning_file();
            file.image.extended_inode = extended;
            file.image.xattr_icount = xattr_icount;
            let (image, content) = file.finish();
            phases.push(image.layout().index_at % 32);
            assert_both_read_as(&image, &content);
        }
    }
    phases.sort_unstable();
    phases.dedup();
    assert_eq!(phases, [0, 8, 16, 24]);
}

#[test]
fn a_full_index_gives_the_blocks_of_a_big_pcluster_at_its_first_non_head() {
    let mut file = File::new(IndexKind::Full);
    file.image.big_pclusters = true;
    file.image.cluster_bits_above_block = 1;
    file.repeating(2 * BLOCK, 2);
    file.repeating(6 * BLOCK, 3);
    file.repeating(3 * BLOCK, 2);
    file.literals(3 * BLOCK + 1712, 4);
    file.repeating(5000, 1);
    let (image, content) = file.finish();
    assert_read_as(&image, &content);
}

#[test]
fn a_compact_index_gives_the_blocks_of_a_big_pcluster_at_its_first_non_head() {
    let mut file = File::new(IndexKind::Compact);
    file.image.big_pclusters = true;
    file.repeating(BLOCK, 1);
    file.repeating(3 * BLOCK, 3);
    file.repeating(2 * BLOCK + 500, 2);
    file.repeating(BLOCK, 1);
    file.repeating(5000, 2);
    let (image, content) = file.finish();
    assert_both_read_as(&image, &content);
}

#[test]
fn heads_of_each_type_that_start_inside_their_logical_cluster_are_read() {
    for index in BOTH_INDEXES {
        let mut file = File::new(index);
        file.repeating_as(Head::Head1, 5000, 1);
        file.plain(4000, 1);
        file.repeating_as(Head::Head2, 4000, 1);
        file.repeating_as(Head::Head1, 3000, 1);
        let (image, content) = file.finish();
        assert_both_read_as(&image, &content);
    }
}

#[test]
fn a_pcluster_over_several_logical_clusters_is_read() {
    for index in BOTH_INDEXES {
        let mut file = File::new(index);
        file.repeating(4 * BLOCK + 100, 1);
        file.repeating(2 * BLOCK, 1);
        file.repeating(3000, 1);
        let (image, content) = file.finish();
        assert_both_read_as(&image, &content);
    }
}

const LITERALS_OF_ONE_BLOCK: usize = BLOCK - 1 - 16;

#[test]
fn lz4_with_zero_padding_is_read_from_its_first_byte_that_is_not_zero() {
    for index in BOTH_INDEXES {
        let (image, content) = small_file(index);
        let stored_at = image.layout().first_stored_block * BLOCK;
        assert_eq!(image.build()[stored_at], 0, "the block starts with padding");
        assert_both_read_as(&image, &content);
    }
}

#[test]
fn lz4_without_zero_padding_is_read_from_the_start_of_its_blocks() {
    for index in BOTH_INDEXES {
        let mut file = File::new(index);
        file.image.lz4_zero_padding = false;
        file.literals(LITERALS_OF_ONE_BLOCK, 1);
        let (image, content) = file.finish();
        assert_eq!(image.stored[0].bytes.len(), BLOCK);
        assert_both_read_as(&image, &content);
    }
}

#[test]
fn an_extended_inode_with_an_attribute_area_is_read() {
    for index in BOTH_INDEXES {
        let mut file = File::new(index);
        file.image.extended_inode = true;
        file.image.xattr_icount = 4;
        file.repeating(5000, 1);
        file.repeating(3000, 1);
        let (image, content) = file.finish();
        assert_both_read_as(&image, &content);
    }
}

#[test]
fn an_attribute_area_of_only_its_header_is_skipped_to_find_the_index() {
    for index in BOTH_INDEXES {
        let mut file = File::new(index);
        file.image.xattr_icount = 1;
        file.repeating(5000, 1);
        let (image, content) = file.finish();
        assert_both_read_as(&image, &content);
    }
}

#[test]
fn the_runs_of_a_compressed_file_give_its_bytes_where_the_image_stores_them() {
    let mut file = File::new(IndexKind::Compact);
    file.repeating(5000, 1);
    file.plain(4096, 1);
    file.literals(1000, 1);
    let (image, content) = file.finish();
    let bytes = image.build();
    let files = ImageFiles::open(source_of(bytes.clone())).unwrap();
    let stored = files.stored_file(FILE_NAME).unwrap().unwrap();
    assert_same_bytes(&read_runs(&bytes, &stored), &content, "the runs");
}
