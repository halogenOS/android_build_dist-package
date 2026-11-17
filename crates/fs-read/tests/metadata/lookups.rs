// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-or-later

use std::ops::Range;
use std::rc::Rc;

use byte_io::read_all;
use fs_read::ImageFiles;
use fs_read::testing::{RecordingSource, read_runs, source_of};

use crate::erofs_image::{self, synthetic_erofs};
use crate::ext4_image::{
    self, FAR_APART_FILES, far_apart_content, far_apart_content_ranges, far_apart_ext4,
    synthetic_ext4,
};

fn content_at(files: &ImageFiles, path: &str) -> Option<Vec<u8>> {
    files
        .file(path)
        .unwrap()
        .map(|body| read_all(body.as_ref()).unwrap())
}

#[test]
fn an_ext4_file_is_found_by_its_path() {
    let files = ImageFiles::open(source_of(synthetic_ext4().bytes)).unwrap();

    assert_eq!(
        content_at(&files, "bin/cnd").as_deref(),
        Some(ext4_image::CND_CONTENT)
    );
}

#[test]
fn an_ext4_path_to_no_regular_file_finds_nothing() {
    let files = ImageFiles::open(source_of(synthetic_ext4().bytes)).unwrap();

    for path in [
        "bin",
        "link",
        "fifo",
        "missing",
        "bin/missing",
        "bin/cnd/more",
    ] {
        assert_eq!(content_at(&files, path), None, "{path}");
    }
}

#[test]
fn an_erofs_file_is_found_by_its_path() {
    let files = ImageFiles::open(source_of(synthetic_erofs())).unwrap();

    assert_eq!(
        content_at(&files, "cnd").as_deref(),
        Some(erofs_image::CND_CONTENT)
    );
}

#[test]
fn an_erofs_path_to_no_regular_file_finds_nothing() {
    let files = ImageFiles::open(source_of(synthetic_erofs())).unwrap();

    for path in ["link", "missing", "cnd/more", "link/more"] {
        assert_eq!(content_at(&files, path), None, "{path}");
    }
}

#[test]
fn finding_a_file_reads_none_of_the_content_of_the_other_files() {
    let source = Rc::new(RecordingSource::new(far_apart_ext4().bytes));
    let files = ImageFiles::open(Rc::<RecordingSource>::clone(&source)).unwrap();
    let (name, _, byte) = FAR_APART_FILES[1];

    assert_eq!(content_at(&files, name), Some(far_apart_content(byte)));
    let ranges = far_apart_content_ranges();
    for other in [&ranges[0], &ranges[2]] {
        let other: Range<u64> = other.start as u64..other.end as u64;
        assert_eq!(source.bytes_read_of(&other, 0), 0, "read of {other:?}");
    }
}

fn stored_content(image: &[u8], path: &str) -> Vec<u8> {
    let files = ImageFiles::open(source_of(image.to_vec())).unwrap();
    let stored = files
        .stored_file(path)
        .unwrap()
        .expect("the image has the file");
    read_runs(image, &stored)
}

#[test]
fn the_runs_of_a_file_give_its_bytes_where_the_image_stores_them() {
    let ext4 = synthetic_ext4().bytes;
    assert_eq!(stored_content(&ext4, "bin/cnd"), ext4_image::CND_CONTENT);
    let (name, _, byte) = FAR_APART_FILES[1];
    assert_eq!(
        stored_content(&far_apart_ext4().bytes, name),
        far_apart_content(byte)
    );
    assert_eq!(
        stored_content(&synthetic_erofs(), "cnd"),
        erofs_image::CND_CONTENT
    );
}

#[test]
fn a_path_to_no_regular_file_has_no_stored_file() {
    let ext4 = ImageFiles::open(source_of(synthetic_ext4().bytes)).unwrap();
    let erofs = ImageFiles::open(source_of(synthetic_erofs())).unwrap();
    for (files, path) in [
        (&ext4, "bin"),
        (&ext4, "link"),
        (&erofs, "link"),
        (&erofs, "missing"),
    ] {
        assert_eq!(files.stored_file(path).unwrap(), None, "{path}");
    }
}
