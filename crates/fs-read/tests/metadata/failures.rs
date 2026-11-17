// SPDX-License-Identifier: GPL-3.0-or-later

use std::ops::Range;
use std::rc::Rc;

use byte_io::{SourceError, read_all};
use fs_read::testing::{FAILURE_MESSAGE, FAILURE_NAME, FailingSource};
use fs_read::{Entry, FsReadError, walk, walk_with_metadata};

use crate::erofs_image::{shared_attribute_area, synthetic_erofs};
use crate::ext4_image::{Ext4Layout, far_apart_ext4, far_directory_ext4, synthetic_ext4};

fn is_the_failure(error: &SourceError) -> bool {
    matches!(error, SourceError::Host { name, message }
        if name == FAILURE_NAME && message == FAILURE_MESSAGE)
}

fn walk_error_failing_at(image: Vec<u8>, failing: Range<usize>) -> FsReadError {
    let source = Rc::new(FailingSource::new(image));
    source.fail_reads_of(failing.start as u64..failing.end as u64);
    walk(source).unwrap_err()
}

#[test]
fn a_failed_read_while_ext4_loads_is_the_failure_of_the_source() {
    let block_size = Ext4Layout::DEFAULT.block_size;
    let error = walk_error_failing_at(synthetic_ext4().bytes, block_size..2 * block_size);
    assert!(
        matches!(&error, FsReadError::ReadImage(failure) if is_the_failure(failure)),
        "{error:?}"
    );
}

#[test]
fn a_failed_read_while_ext4_is_walked_is_the_failure_of_the_source() {
    let (image, far_directory) = far_directory_ext4();
    let error = walk_error_failing_at(image.bytes, far_directory);
    assert!(
        matches!(&error, FsReadError::ReadImage(failure) if is_the_failure(failure)),
        "{error:?}"
    );
}

#[test]
fn a_failed_read_while_ext4_metadata_is_walked_is_the_failure_of_the_source() {
    let (image, far_directory) = far_directory_ext4();
    let source = Rc::new(FailingSource::new(image.bytes));
    source.fail_reads_of(far_directory.start as u64..far_directory.end as u64);

    let error = walk_with_metadata(source).unwrap_err();

    assert!(
        matches!(&error, FsReadError::ReadImage(failure) if is_the_failure(failure)),
        "{error:?}"
    );
}

#[test]
fn a_failed_read_while_erofs_metadata_is_walked_is_the_failure_of_the_source() {
    let shared = shared_attribute_area();
    let source = Rc::new(FailingSource::new(synthetic_erofs()));
    source.fail_reads_of(shared.start as u64..shared.end as u64);

    let error = walk_with_metadata(source).unwrap_err();

    assert!(
        matches!(&error, FsReadError::ReadImage(failure) if is_the_failure(failure)),
        "{error:?}"
    );
}

#[test]
fn a_failed_read_of_an_ext4_body_after_the_walk_is_the_failure_of_the_source() {
    let source = Rc::new(FailingSource::new(far_apart_ext4().bytes));
    let entries = walk(Rc::<FailingSource>::clone(&source)).unwrap();
    source.fail_reads_of(0..u64::MAX);
    let Some((_, Entry::File { body })) = entries.first() else {
        panic!("the image has no file");
    };

    let error = read_all(body.as_ref()).unwrap_err();

    assert!(is_the_failure(&error), "{error:?}");
}
