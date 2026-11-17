// SPDX-License-Identifier: GPL-3.0-or-later
use std::ops::Range;
use std::rc::Rc;

use byte_io::SourceError;

use super::{ImageBytes, ReadWindow};
use crate::Format;
use crate::error::{Corruption, FsReadError};
use crate::testing::{FAILURE_MESSAGE, FAILURE_NAME, FailingSource, RecordingSource};

const WINDOW: usize = 16;
const IMAGE_LEN: u8 = 60;

fn image() -> Vec<u8> {
    (0..IMAGE_LEN).collect()
}

fn image_part(range: Range<u8>) -> Vec<u8> {
    range.collect()
}

fn only_read(range: Range<u64>) -> Vec<Range<u64>> {
    vec![range]
}

fn image_bytes_over(source: &Rc<RecordingSource>) -> ImageBytes {
    ImageBytes::new(Rc::<RecordingSource>::clone(source), Format::Ext4)
}

fn window_over(source: &Rc<RecordingSource>) -> ReadWindow {
    ReadWindow::new(image_bytes_over(source), WINDOW)
}

fn read(window: &ReadWindow, at: u64, len: usize) -> Vec<u8> {
    window
        .read(at, len)
        .unwrap()
        .slice(0, len)
        .unwrap()
        .to_vec()
}

fn is_past_the_end(error: &FsReadError) -> bool {
    matches!(
        error,
        FsReadError::Corrupt {
            format: Format::Ext4,
            kind: Corruption::StructureReachesPastEnd,
        }
    )
}

#[test]
fn a_read_of_the_image_returns_the_bytes_of_the_range_in_one_read_of_the_source() {
    let source = Rc::new(RecordingSource::new(image()));

    let structure = image_bytes_over(&source).read(10, 6).unwrap();

    assert_eq!(structure.slice(0, 6).unwrap(), image_part(10..16));
    assert_eq!(source.reads(), only_read(10..16));
}

#[test]
fn a_read_that_ends_past_the_end_of_the_image_is_corruption_and_not_a_failed_read() {
    let source = Rc::new(RecordingSource::new(image()));

    let error = image_bytes_over(&source).read(58, 4).unwrap_err();

    assert!(is_past_the_end(&error), "{error:?}");
    assert!(
        source.reads().is_empty(),
        "the range is checked before any read"
    );
}

#[test]
fn a_second_read_inside_the_fetched_block_makes_no_read_of_the_source() {
    let source = Rc::new(RecordingSource::new(image()));
    let window = window_over(&source);

    assert_eq!(read(&window, 20, 4), image_part(20..24));
    assert_eq!(read(&window, 26, 4), image_part(26..30));

    assert_eq!(source.reads(), only_read(16..32));
}

#[test]
fn a_read_before_the_structure_that_started_the_fetch_makes_no_read_of_the_source() {
    let source = Rc::new(RecordingSource::new(image()));
    let window = window_over(&source);

    assert_eq!(read(&window, 28, 4), image_part(28..32));
    assert_eq!(read(&window, 17, 4), image_part(17..21));

    assert_eq!(source.reads(), only_read(16..32));
}

#[test]
fn a_read_outside_the_fetched_block_fetches_the_block_that_contains_it() {
    let source = Rc::new(RecordingSource::new(image()));
    let window = window_over(&source);

    assert_eq!(read(&window, 20, 4), image_part(20..24));
    assert_eq!(read(&window, 4, 4), image_part(4..8));

    assert_eq!(source.reads(), [16..32, 0..16]);
}

#[test]
fn a_structure_that_crosses_the_end_of_its_block_is_fetched_from_its_start() {
    let source = Rc::new(RecordingSource::new(image()));
    let window = window_over(&source);

    assert_eq!(read(&window, 28, 8), image_part(28..36));

    assert_eq!(source.reads(), only_read(28..44));
}

#[test]
fn a_structure_longer_than_the_window_is_fetched_whole() {
    let source = Rc::new(RecordingSource::new(image()));
    let window = window_over(&source);

    assert_eq!(read(&window, 18, 40), image_part(18..58));

    assert_eq!(source.reads(), only_read(18..58));
}

#[test]
fn the_fetch_of_the_last_block_ends_at_the_end_of_the_image() {
    let source = Rc::new(RecordingSource::new(image()));
    let window = window_over(&source);

    assert_eq!(read(&window, 56, 4), image_part(56..60));

    assert_eq!(source.reads(), only_read(48..60));
}

#[test]
fn a_structure_that_ends_past_the_end_of_the_image_is_corruption() {
    let source = Rc::new(RecordingSource::new(image()));
    let window = window_over(&source);

    let error = window.read(58, 4).unwrap_err();

    assert!(is_past_the_end(&error), "{error:?}");
}

#[test]
fn a_structure_that_starts_past_the_end_of_the_image_is_corruption() {
    let source = Rc::new(RecordingSource::new(image()));
    let window = window_over(&source);

    let error = window.read(100, 4).unwrap_err();

    assert!(is_past_the_end(&error), "{error:?}");
}

#[test]
fn a_read_up_to_returns_the_bytes_that_the_image_has() {
    let source = Rc::new(RecordingSource::new(image()));
    let window = window_over(&source);

    let structure = window.read_up_to(56, WINDOW).unwrap();

    assert_eq!(structure.slice(0, 4).unwrap(), image_part(56..60));
    let error = structure.slice(0, 5).unwrap_err();
    assert!(is_past_the_end(&error), "{error:?}");
}

#[test]
fn a_read_up_to_from_a_position_past_the_end_of_the_image_is_corruption() {
    let source = Rc::new(RecordingSource::new(image()));
    let window = window_over(&source);

    let error = window.read_up_to(100, WINDOW).unwrap_err();

    assert!(is_past_the_end(&error), "{error:?}");
}

#[test]
fn a_failed_fetch_is_the_failure_of_the_source_and_leaves_the_last_fetch_usable() {
    let source = Rc::new(FailingSource::new(image()));
    let image_bytes = ImageBytes::new(Rc::<FailingSource>::clone(&source), Format::Ext4);
    let window = ReadWindow::new(image_bytes, WINDOW);
    assert_eq!(read(&window, 4, 4), image_part(4..8));
    source.fail_reads_of(16..32);

    let error = window.read(20, 4).unwrap_err();

    assert!(
        matches!(&error, FsReadError::ReadImage(SourceError::Host { name, message })
            if name == FAILURE_NAME && message == FAILURE_MESSAGE),
        "{error:?}"
    );
    source.fail_reads_of(0..u64::MAX);
    assert_eq!(read(&window, 8, 4), image_part(8..12));
}
