// SPDX-License-Identifier: GPL-3.0-only

//! The reading of a file at any offset.

use std::fs::{self, File};
use std::io::{self, Seek, SeekFrom};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::rc::Rc;

use byte_file::FileSource;
use byte_io::{ByteSource, Scratch, SliceSource, SourceBody, SourceError, copy_body, read_all};

const DIGITS: &[u8] = b"0123456789";

fn fixture(name: &str, bytes: &[u8]) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("byte-file-{name}"));
    fs::write(&path, bytes).unwrap();
    path
}

fn read(source: &FileSource, offset: u64, len: usize) -> Result<Vec<u8>, SourceError> {
    let mut buf = vec![0; len];
    source.read_at(offset, &mut buf)?;
    Ok(buf)
}

#[test]
fn reports_the_length_of_the_file() {
    let source = FileSource::open(&fixture("length", DIGITS)).unwrap();
    assert_eq!(source.len(), 10);
    assert!(!source.is_empty());
}

#[test]
fn an_empty_file_is_an_empty_source() {
    let source = FileSource::open(&fixture("empty", b"")).unwrap();
    assert!(source.is_empty());
}

#[test]
fn an_opened_file_is_read_with_its_length() {
    let file = File::open(fixture("from-file", DIGITS)).unwrap();
    let source = FileSource::from_file(file).unwrap();
    assert_eq!(source.len(), 10);
    assert_eq!(read(&source, 0, 10).unwrap(), DIGITS);
    assert_eq!(read(&source, 4, 3).unwrap(), b"456");
    assert_eq!(source.read_up_to(7, 3).unwrap(), b"789");
}

#[test]
fn an_opened_file_is_read_from_its_first_byte_wherever_its_position_is() {
    let mut file = File::open(fixture("from-file-moved", DIGITS)).unwrap();
    assert_eq!(file.seek(SeekFrom::Start(6)).unwrap(), 6);
    let source = FileSource::from_file(file).unwrap();
    assert_eq!(source.len(), 10);
    assert_eq!(read(&source, 0, 3).unwrap(), b"012");
    assert_eq!(read(&source, 8, 2).unwrap(), b"89");
}

#[test]
fn an_opened_empty_file_is_an_empty_source() {
    let file = File::open(fixture("from-file-empty", b"")).unwrap();
    let source = FileSource::from_file(file).unwrap();
    assert!(source.is_empty());
    assert!(matches!(
        read(&source, 0, 1),
        Err(SourceError::PastEnd {
            offset: 0,
            len: 1,
            size: 0
        })
    ));
}

#[test]
fn reads_ranges_in_any_order() {
    let source = FileSource::open(&fixture("ranges", DIGITS)).unwrap();
    assert_eq!(read(&source, 6, 3).unwrap(), b"678");
    assert_eq!(read(&source, 0, 2).unwrap(), b"01");
    assert_eq!(read(&source, 6, 3).unwrap(), b"678");
    assert_eq!(read(&source, 7, 3).unwrap(), b"789");
}

#[test]
fn a_read_past_the_end_reports_what_was_asked() {
    let source = FileSource::open(&fixture("past-end", DIGITS)).unwrap();
    let Err(SourceError::PastEnd { offset, len, size }) = read(&source, 8, 3) else {
        panic!("expected PastEnd");
    };
    assert_eq!((offset, len, size), (8, 3, 10));
}

#[test]
fn a_file_that_shrinks_after_opening_fails_as_io() {
    let path = fixture("shrinks", DIGITS);
    let source = FileSource::open(&path).unwrap();
    fs::write(&path, b"01").unwrap();
    assert!(matches!(read(&source, 0, 10), Err(SourceError::Io(_))));
}

#[test]
fn a_missing_file_is_reported_as_not_found() {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("byte-file-does-not-exist");
    let error = FileSource::open(&path).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
}

#[test]
fn a_body_over_a_slice_of_a_file_is_copied_through_a_scratch_buffer() {
    let source = Rc::new(FileSource::open(&fixture("slice", DIGITS)).unwrap());
    let body = SourceBody::new(Rc::new(SliceSource::new(source, 2, 6).unwrap()));
    let mut copy = Vec::new();
    assert_eq!(
        copy_body(
            &body,
            &mut copy,
            &mut Scratch::new(NonZeroUsize::new(4).unwrap())
        )
        .unwrap(),
        6
    );
    assert_eq!(copy, b"234567");
    assert_eq!(read_all(&body).unwrap(), b"234567");
}

#[test]
fn a_path_source_reads_the_file_at_each_read() {
    let path = fixture("path-source", DIGITS);
    let source = byte_file::PathSource::open(&path).unwrap();
    let mut buf = [0; 4];
    source.read_at(3, &mut buf).unwrap();
    assert_eq!(&buf, b"3456");
    assert_eq!(source.read_up_to(8, 2).unwrap(), b"89");
    assert!(matches!(
        source.read_at(8, &mut buf),
        Err(SourceError::PastEnd { .. })
    ));
}
