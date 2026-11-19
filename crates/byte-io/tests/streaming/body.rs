// SPDX-License-Identifier: GPL-3.0-only

use std::cell::Cell;
use std::rc::Rc;

use byte_io::{Body, BodyReader, SourceBody, SourceError, VecBody, read_all, to_len};

use crate::support::{DIGITS, DeclaredBody, digits_source, digits_window};

#[test]
fn a_vec_body_declares_its_length_and_opens_again_and_again() {
    let body = VecBody::new(DIGITS.to_vec());
    assert_eq!(body.len(), 10);
    assert_eq!(read_all(&body).unwrap(), DIGITS);
    assert_eq!(read_all(&body).unwrap(), DIGITS);
}

#[test]
fn a_vec_body_reader_hands_out_pieces_and_then_zero() {
    let body = VecBody::new(DIGITS.to_vec());
    let mut reader = body.open().unwrap();
    let mut piece = [0; 4];
    let lens: Vec<usize> = (0..4).map(|_| reader.read(&mut piece).unwrap()).collect();
    assert_eq!(lens, [4, 4, 2, 0]);
}

#[test]
fn a_source_body_declares_the_length_of_its_source_and_serves_all_of_it() {
    let body = SourceBody::new(digits_source());
    assert_eq!(body.len(), 10);
    assert_eq!(read_all(&body).unwrap(), DIGITS);
    assert_eq!(read_all(&body).unwrap(), DIGITS);
}

#[test]
fn a_source_body_over_a_window_serves_the_window_of_the_source() {
    let body = digits_window(2, 5);
    assert_eq!(body.len(), 5);
    assert_eq!(read_all(&body).unwrap(), b"23456");
    assert_eq!(read_all(&body).unwrap(), b"23456");
}

#[test]
fn the_reader_of_a_window_never_leaves_the_window() {
    let body = digits_window(2, 5);
    let mut reader = body.open().unwrap();
    let mut piece = [0; 4];
    assert_eq!(reader.read(&mut piece).unwrap(), 4);
    assert_eq!(&piece, b"2345");
    assert_eq!(reader.read(&mut piece).unwrap(), 1);
    assert_eq!(piece[0], b'6');
    assert_eq!(reader.read(&mut piece).unwrap(), 0);
}

#[test]
fn a_source_body_over_an_empty_window_is_empty() {
    assert_eq!(read_all(&digits_window(10, 0)).unwrap(), []);
}

#[test]
fn read_all_of_an_empty_body_is_empty() {
    assert_eq!(read_all(&VecBody::new(Vec::new())).unwrap(), []);
}

#[test]
fn read_all_of_a_large_body_reads_every_byte() {
    let bytes: Vec<u8> = (0..100_000_u32).map(|n| n.to_le_bytes()[0]).collect();
    assert_eq!(read_all(&VecBody::new(bytes.clone())).unwrap(), bytes);
}

struct ByteByByteBody {
    len: usize,
    zeroed: Cell<usize>,
}

const ONE_BYTE: u8 = b'x';
const MARKER: u8 = 0xFF;

impl Body for ByteByByteBody {
    fn len(&self) -> u64 {
        to_len(self.len)
    }

    fn open(&self) -> Result<Box<dyn BodyReader + '_>, SourceError> {
        Ok(Box::new(ByteByByteReader {
            body: self,
            delivered: 0,
        }))
    }
}

struct ByteByByteReader<'a> {
    body: &'a ByteByByteBody,
    delivered: usize,
}

impl BodyReader for ByteByByteReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, SourceError> {
        let zeroed: usize = buf.iter().map(|&byte| usize::from(byte == 0)).sum();
        self.body.zeroed.set(self.body.zeroed.get() + zeroed);
        buf.fill(MARKER);
        if self.delivered == self.body.len || buf.is_empty() {
            return Ok(0);
        }
        buf[0] = ONE_BYTE;
        self.delivered += 1;
        Ok(1)
    }
}

#[test]
fn read_all_zeroes_each_byte_of_its_vector_once_when_a_reader_hands_out_one_byte_per_read() {
    let body = ByteByByteBody {
        len: 4096,
        zeroed: Cell::new(0),
    };

    assert_eq!(read_all(&body).unwrap(), vec![ONE_BYTE; 4096]);

    assert!(body.zeroed.get() <= 4096 + 1, "{} bytes", body.zeroed.get());
}

#[test]
fn read_all_refuses_a_body_that_ends_early() {
    let body = DeclaredBody {
        declared: 12,
        bytes: DIGITS.to_vec(),
    };
    assert!(matches!(
        read_all(&body),
        Err(SourceError::BodyEndedEarly {
            declared: 12,
            delivered: 10
        })
    ));
}

#[test]
fn read_all_refuses_a_body_that_delivers_more_than_declared() {
    let body = DeclaredBody {
        declared: 8,
        bytes: DIGITS.to_vec(),
    };
    assert!(matches!(
        read_all(&body),
        Err(SourceError::BodyExceedsLength { declared: 8 })
    ));
}

#[test]
fn read_all_does_not_reserve_the_declared_length_of_a_body_that_holds_less() {
    let body = DeclaredBody {
        declared: u64::MAX,
        bytes: DIGITS.to_vec(),
    };
    assert!(matches!(
        read_all(&body),
        Err(SourceError::BodyEndedEarly { delivered: 10, .. })
    ));
}

#[test]
fn a_body_behind_a_trait_object_shows_its_length_and_not_its_bytes() {
    let body: Rc<dyn Body> = Rc::new(VecBody::new(DIGITS.to_vec()));
    assert_eq!(format!("{body:?}"), "Body { len: 10 }");
}
