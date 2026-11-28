// SPDX-License-Identifier: GPL-3.0-only

//! The time a file is open while it is read.

use std::fs;
use std::path::PathBuf;

use byte_file::FileBody;
use byte_io::Body;

fn open_descriptors() -> usize {
    fs::read_dir("/dev/fd").unwrap().count()
}

#[test]
fn a_file_is_open_only_while_its_reader_lives() {
    let before = open_descriptors();
    let bodies: Vec<FileBody> = (0..200)
        .map(|n| {
            let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("open-files-{n}"));
            fs::write(&path, b"bytes").unwrap();
            FileBody::find(&path).unwrap().expect("a regular file")
        })
        .collect();
    assert_eq!(open_descriptors(), before, "looked up");

    let reader = bodies[0].open().unwrap();
    assert_eq!(open_descriptors(), before + 1, "one reader alive");

    drop(reader);
    assert_eq!(open_descriptors(), before, "the reader dropped");
}
