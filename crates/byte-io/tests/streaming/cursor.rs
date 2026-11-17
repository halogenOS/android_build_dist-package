// SPDX-License-Identifier: GPL-3.0-or-later

use std::io::{self, Read, Seek, SeekFrom};
use std::rc::Rc;

use byte_io::{SourceCursor, SourceError};

use crate::support::{BrokenSource, DIGITS, digits_source};

#[test]
fn reads_front_to_back_in_pieces() {
    let mut cursor = SourceCursor::new(digits_source());
    let mut piece = [0; 4];
    assert_eq!(cursor.read(&mut piece).unwrap(), 4);
    assert_eq!(&piece, b"0123");
    assert_eq!(cursor.read(&mut piece).unwrap(), 4);
    assert_eq!(&piece, b"4567");
    assert_eq!(cursor.read(&mut piece).unwrap(), 2);
    assert_eq!(&piece[..2], b"89");
    assert_eq!(cursor.read(&mut piece).unwrap(), 0);
}

#[test]
fn read_to_end_returns_the_whole_source() {
    let mut cursor = SourceCursor::new(digits_source());
    let mut all = Vec::new();
    let read = cursor.read_to_end(&mut all).unwrap();
    assert_eq!((read, all.as_slice()), (10, DIGITS));
}

#[test]
fn seeks_from_start_current_and_end() {
    let mut cursor = SourceCursor::new(digits_source());
    assert_eq!(cursor.seek(SeekFrom::Start(6)).unwrap(), 6);
    assert_eq!(cursor.seek(SeekFrom::Current(-2)).unwrap(), 4);
    assert_eq!(cursor.seek(SeekFrom::End(-1)).unwrap(), 9);
    let mut last = [0; 1];
    cursor.read_exact(&mut last).unwrap();
    assert_eq!(&last, b"9");
}

#[test]
fn a_position_behind_the_end_reads_nothing() {
    let mut cursor = SourceCursor::new(digits_source());
    assert_eq!(cursor.seek(SeekFrom::Start(25)).unwrap(), 25);
    let mut piece = [0; 4];
    assert_eq!(cursor.read(&mut piece).unwrap(), 0);
}

#[test]
fn a_seek_before_the_start_fails_and_keeps_the_position() {
    let mut cursor = SourceCursor::new(digits_source());
    assert_eq!(cursor.seek(SeekFrom::Start(3)).unwrap(), 3);
    let error = cursor.seek(SeekFrom::Current(-4)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(cursor.stream_position().unwrap(), 3);
}

#[test]
fn a_failure_of_the_source_stays_readable_inside_the_io_error() {
    let mut cursor = SourceCursor::new(Rc::new(BrokenSource));
    let error = cursor.read(&mut [0; 4]).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Other);
    let source = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<SourceError>())
        .expect("the SourceError rides inside the io::Error");
    assert!(matches!(source, SourceError::Host { .. }));
}
