// SPDX-License-Identifier: GPL-3.0-or-later

use byte_io::{ByteSource, MemorySource, SliceSource, SourceError, clamp_len};

use crate::support::{DIGITS, digits_source};

fn read(source: &MemorySource, offset: u64, len: usize) -> Result<Vec<u8>, SourceError> {
    let mut buf = vec![0; len];
    source.read_at(offset, &mut buf)?;
    Ok(buf)
}

#[test]
fn reads_a_range_in_the_middle() {
    let source = MemorySource::new(DIGITS.to_vec());
    assert_eq!(read(&source, 3, 4).unwrap(), b"3456");
}

#[test]
fn reads_the_whole_source() {
    let source = MemorySource::new(DIGITS.to_vec());
    assert_eq!(source.len(), 10);
    assert_eq!(read(&source, 0, 10).unwrap(), DIGITS);
}

#[test]
fn a_read_that_ends_at_the_end_succeeds() {
    let source = MemorySource::new(DIGITS.to_vec());
    assert_eq!(read(&source, 7, 3).unwrap(), b"789");
}

#[test]
fn an_empty_read_at_the_end_succeeds() {
    let source = MemorySource::new(DIGITS.to_vec());
    assert_eq!(read(&source, 10, 0).unwrap(), []);
}

#[test]
fn a_read_past_the_end_reports_what_was_asked() {
    let source = MemorySource::new(DIGITS.to_vec());
    let Err(SourceError::PastEnd { offset, len, size }) = read(&source, 8, 3) else {
        panic!("expected PastEnd");
    };
    assert_eq!((offset, len, size), (8, 3, 10));
}

#[test]
fn a_read_that_starts_past_the_end_fails() {
    let source = MemorySource::new(DIGITS.to_vec());
    assert!(matches!(
        read(&source, 11, 0),
        Err(SourceError::PastEnd { .. })
    ));
}

#[test]
fn an_offset_that_overflows_with_the_length_fails() {
    let source = MemorySource::new(DIGITS.to_vec());
    assert!(matches!(
        read(&source, u64::MAX, 2),
        Err(SourceError::PastEnd { .. })
    ));
}

#[test]
fn ensure_range_accepts_exactly_the_source() {
    let source = MemorySource::new(DIGITS.to_vec());
    assert!(source.ensure_range(0, 10).is_ok());
    assert!(matches!(
        source.ensure_range(1, 10),
        Err(SourceError::PastEnd {
            offset: 1,
            len: 10,
            size: 10
        })
    ));
}

#[test]
fn clamp_len_is_the_smaller_of_the_length_and_the_limit() {
    assert_eq!(clamp_len(3, 4), 3);
    assert_eq!(clamp_len(9, 4), 4);
    assert_eq!(clamp_len(u64::MAX, 4), 4);
}

#[test]
fn a_slice_source_reads_inside_its_window_only() {
    let slice = SliceSource::new(digits_source(), 2, 5).unwrap();
    assert_eq!(slice.len(), 5);
    let mut buf = [0; 3];
    slice.read_at(1, &mut buf).unwrap();
    assert_eq!(&buf, b"345");
    assert!(matches!(
        slice.read_at(3, &mut buf),
        Err(SourceError::PastEnd {
            offset: 3,
            len: 3,
            size: 5
        })
    ));
}

#[test]
fn a_slice_source_cannot_be_made_past_the_end_of_its_source() {
    assert!(matches!(
        SliceSource::new(digits_source(), 8, 3),
        Err(SourceError::PastEnd { .. })
    ));
}

#[test]
fn a_slice_source_reports_the_range_of_its_source_that_it_serves() {
    let slice = SliceSource::new(digits_source(), 2, 5).unwrap();
    assert_eq!(slice.range(), 2..7);
}
