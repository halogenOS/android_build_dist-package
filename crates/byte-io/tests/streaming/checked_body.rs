// SPDX-License-Identifier: GPL-3.0-only

use std::cell::Cell;
use std::rc::Rc;

use byte_io::{
    Body, BodyReader, CheckedBody, RunningChecksum, SourceError, VecBody, read_all, to_len,
};

use crate::support::DIGITS;

#[derive(Clone, Default)]
struct ByteSum(u64);

impl RunningChecksum for ByteSum {
    type Value = u64;

    fn update(&mut self, piece: &[u8]) {
        self.0 += piece.iter().map(|&byte| u64::from(byte)).sum::<u64>();
    }

    fn finish(self) -> u64 {
        self.0
    }
}

const DIGITS_SUM: u64 = 525;

struct ChangingBody {
    first: &'static [u8],
    later: &'static [u8],
    opens: Cell<usize>,
}

impl Body for ChangingBody {
    fn len(&self) -> u64 {
        to_len(self.first.len())
    }

    fn open(&self) -> Result<Box<dyn BodyReader + '_>, SourceError> {
        let opened = self.opens.replace(self.opens.get() + 1);
        Ok(Box::new(if opened == 0 { self.first } else { self.later }))
    }
}

fn checked(bytes: &[u8], prefix: &[u8], expected: u64) -> CheckedBody<ByteSum> {
    CheckedBody::new(
        Rc::new(VecBody::new(bytes.to_vec())),
        ByteSum::default(),
        prefix,
        expected,
    )
}

#[test]
fn bytes_with_the_expected_checksum_are_delivered_at_every_opening() {
    let body = checked(DIGITS, &[], DIGITS_SUM);

    assert_eq!(body.len(), 10);
    assert_eq!(read_all(&body).unwrap(), DIGITS);
    assert_eq!(read_all(&body).unwrap(), DIGITS);
}

#[test]
fn the_prefix_counts_into_the_checksum_and_is_not_delivered() {
    let body = checked(DIGITS, &[1, 2], DIGITS_SUM + 3);

    assert_eq!(read_all(&body).unwrap(), DIGITS);
}

#[test]
fn bytes_with_another_checksum_fail_at_the_end_of_the_body() {
    let body = checked(b"0123456780", &[], DIGITS_SUM);

    assert!(matches!(read_all(&body), Err(SourceError::BodyChanged)));
}

#[test]
fn a_body_that_ends_early_fails() {
    let body = checked(&DIGITS[..9], &[], DIGITS_SUM);

    assert!(matches!(read_all(&body), Err(SourceError::BodyChanged)));
}

#[test]
fn bytes_that_changed_since_the_first_opening_fail_at_the_second() {
    let changing = ChangingBody {
        first: b"0123456789",
        later: b"0123456780",
        opens: Cell::new(0),
    };
    let body = CheckedBody::new(Rc::new(changing), ByteSum::default(), &[], DIGITS_SUM);

    assert_eq!(read_all(&body).unwrap(), DIGITS);
    assert!(matches!(read_all(&body), Err(SourceError::BodyChanged)));
}

#[test]
fn a_reader_read_after_its_end_reports_the_end_again() {
    let body = checked(DIGITS, &[], DIGITS_SUM);
    let mut reader = body.open().unwrap();
    let mut piece = [0; 16];

    assert_eq!(reader.read(&mut piece).unwrap(), 10);
    assert_eq!(reader.read(&mut piece).unwrap(), 0);
    assert_eq!(reader.read(&mut piece).unwrap(), 0);
}
