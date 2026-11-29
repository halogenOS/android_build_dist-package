// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use byte_io::{read_all, to_len};
use fs_read::ImageFiles;
use fs_read::testing::erofs_compressed::{FILE_NAME, IndexKind};
use fs_read::testing::erofs_image::BLOCK;
use fs_read::testing::source_of;

use super::{File, assert_same_bytes};

fn three_pclusters(index: IndexKind) -> File {
    let mut file = File::new(index);
    file.repeating(5000, 1);
    file.plain(4096, 1);
    file.literals(1000, 1);
    file
}

#[test]
fn a_compressed_file_opened_by_its_inode_has_the_bytes_of_the_file() {
    for index in [IndexKind::Full, IndexKind::Compact] {
        let (image, content) = three_pclusters(index).finish();
        let files = ImageFiles::open(source_of(image.build())).unwrap();
        let inode = files.file(FILE_NAME).unwrap().unwrap().inode();
        let by_inode = files.file_by_inode(inode).unwrap().unwrap();

        assert_same_bytes(
            &read_all(by_inode.body.as_ref()).unwrap(),
            &content,
            "the file opened by its inode",
        );
    }
}

#[test]
fn the_span_of_a_compressed_file_runs_from_its_inode_to_its_last_pcluster() {
    for index in [IndexKind::Full, IndexKind::Compact] {
        let (image, _) = three_pclusters(index).finish();
        let layout = image.layout();
        let files = ImageFiles::open(source_of(image.build())).unwrap();

        assert_eq!(
            files.file(FILE_NAME).unwrap().unwrap().span().unwrap(),
            to_len(layout.file_inode_at)..=to_len(layout.blocks * BLOCK) - 1,
            "{index:?}"
        );
    }
}
