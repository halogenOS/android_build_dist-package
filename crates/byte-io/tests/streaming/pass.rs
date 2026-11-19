// SPDX-License-Identifier: GPL-3.0-only

use std::num::NonZeroUsize;

use byte_io::{Body, BodyPass, BodyReader, CopyError, Scratch, SourceError, VecBody, to_len};

use crate::support::{DIGITS, DeclaredBody, FullSink, RecordingSink};

fn scratch(len: usize) -> Scratch {
    Scratch::new(NonZeroUsize::new(len).unwrap())
}

struct TrickleBody(Vec<u8>);

impl Body for TrickleBody {
    fn len(&self) -> u64 {
        to_len(self.0.len())
    }

    fn open(&self) -> Result<Box<dyn BodyReader + '_>, SourceError> {
        Ok(Box::new(Trickle(self.0.as_slice())))
    }
}

struct Trickle<'a>(&'a [u8]);

impl BodyReader for Trickle<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, SourceError> {
        let Some((first, rest)) = self.0.split_first() else {
            return Ok(0);
        };
        buf[0] = *first;
        self.0 = rest;
        Ok(1)
    }
}

struct HostFailsBody {
    bytes: Vec<u8>,
    delivered: usize,
}

impl Body for HostFailsBody {
    fn len(&self) -> u64 {
        to_len(self.bytes.len())
    }

    fn open(&self) -> Result<Box<dyn BodyReader + '_>, SourceError> {
        Ok(Box::new(HostFails(&self.bytes[..self.delivered])))
    }
}

struct HostFails<'a>(&'a [u8]);

impl BodyReader for HostFails<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, SourceError> {
        if self.0.is_empty() {
            return Err(SourceError::Host {
                name: "NotReadableError".to_owned(),
                message: "the file changed".to_owned(),
            });
        }
        BodyReader::read(&mut self.0, buf)
    }
}

#[test]
fn parts_in_a_row_are_the_body_in_order() {
    let body = VecBody::new(DIGITS.to_vec());
    let mut pass = BodyPass::open(&body).unwrap();
    let mut sink = RecordingSink::default();
    let mut shared = scratch(4);
    assert_eq!(pass.copy_next(3, &mut sink, &mut shared).unwrap(), 3);
    assert_eq!(pass.copy_next(5, &mut sink, &mut shared).unwrap(), 5);
    assert_eq!(pass.copy_next(2, &mut sink, &mut shared).unwrap(), 2);
    assert_eq!(sink.bytes, DIGITS);
}

#[test]
fn a_part_is_written_in_pieces_of_at_most_the_scratch_length() {
    let body = VecBody::new(DIGITS.to_vec());
    let mut pass = BodyPass::open(&body).unwrap();
    let mut sink = RecordingSink::default();
    assert_eq!(pass.copy_next(7, &mut sink, &mut scratch(3)).unwrap(), 7);
    assert_eq!(sink.write_lens, [3, 3, 1]);
}

#[test]
fn a_part_that_asks_for_more_than_is_left_ends_at_the_declared_length() {
    let body = VecBody::new(DIGITS.to_vec());
    let mut pass = BodyPass::open(&body).unwrap();
    let mut sink = RecordingSink::default();
    let mut shared = scratch(4);
    assert_eq!(pass.copy_next(6, &mut sink, &mut shared).unwrap(), 6);
    assert_eq!(pass.copy_next(100, &mut sink, &mut shared).unwrap(), 4);
    assert_eq!(pass.copy_next(100, &mut sink, &mut shared).unwrap(), 0);
    assert_eq!(sink.bytes, DIGITS);
}

#[test]
fn the_part_that_reaches_the_end_refuses_a_body_with_a_byte_more() {
    let body = DeclaredBody {
        declared: 6,
        bytes: DIGITS.to_vec(),
    };
    let mut pass = BodyPass::open(&body).unwrap();
    let mut sink = RecordingSink::default();
    let mut shared = scratch(4);
    assert_eq!(pass.copy_next(2, &mut sink, &mut shared).unwrap(), 2);
    let error = pass.copy_next(4, &mut sink, &mut shared).unwrap_err();
    assert!(
        matches!(
            error,
            CopyError::Source(SourceError::BodyExceedsLength { declared: 6 })
        ),
        "{error:?}"
    );
}

#[test]
fn a_part_refuses_a_body_that_ends_before_its_declared_length() {
    let body = DeclaredBody {
        declared: 12,
        bytes: DIGITS.to_vec(),
    };
    let mut pass = BodyPass::open(&body).unwrap();
    let mut sink = RecordingSink::default();
    let error = pass.copy_next(12, &mut sink, &mut scratch(4)).unwrap_err();
    assert!(
        matches!(
            error,
            CopyError::Source(SourceError::BodyEndedEarly {
                declared: 12,
                delivered: 10
            })
        ),
        "{error:?}"
    );
}

#[test]
fn a_sink_failure_in_a_part_keeps_its_kind() {
    let body = VecBody::new(DIGITS.to_vec());
    let mut pass = BodyPass::open(&body).unwrap();
    let error = pass
        .copy_next(5, &mut FullSink, &mut scratch(4))
        .unwrap_err();
    let CopyError::Sink(error) = error else {
        panic!("expected a sink error");
    };
    assert_eq!(error.kind(), std::io::ErrorKind::StorageFull);
}

#[test]
fn a_pass_knows_where_it_stands_and_when_it_is_finished() {
    let body = VecBody::new(DIGITS.to_vec());
    let mut pass = BodyPass::open(&body).unwrap();
    let mut sink = RecordingSink::default();
    let mut shared = scratch(4);
    assert_eq!((pass.next_byte(), pass.is_finished()), (0, false));
    assert_eq!(pass.copy_next(6, &mut sink, &mut shared).unwrap(), 6);
    assert_eq!((pass.next_byte(), pass.is_finished()), (6, false));
    assert_eq!(pass.copy_next(6, &mut sink, &mut shared).unwrap(), 4);
    assert_eq!((pass.next_byte(), pass.is_finished()), (10, true));
}

#[test]
fn a_part_of_no_bytes_reads_nothing_while_the_body_has_bytes_left() {
    let body = VecBody::new(DIGITS.to_vec());
    let mut pass = BodyPass::open(&body).unwrap();
    let mut sink = RecordingSink::default();
    assert_eq!(pass.copy_next(0, &mut sink, &mut scratch(4)).unwrap(), 0);
    assert_eq!(pass.next_byte(), 0);
    assert_eq!(sink.write_lens, []);
}

#[test]
fn an_empty_body_is_finished_at_once_and_a_part_of_no_bytes_checks_its_end() {
    let empty = VecBody::new(Vec::new());
    assert!(BodyPass::open(&empty).unwrap().is_finished());

    let surplus = DeclaredBody {
        declared: 0,
        bytes: DIGITS.to_vec(),
    };
    let mut pass = BodyPass::open(&surplus).unwrap();
    let error = pass
        .copy_next(0, &mut RecordingSink::default(), &mut scratch(4))
        .unwrap_err();
    assert!(
        matches!(
            error,
            CopyError::Source(SourceError::BodyExceedsLength { declared: 0 })
        ),
        "{error:?}"
    );
}

#[test]
fn a_part_is_handed_to_the_visitor_in_pieces_of_at_most_the_scratch_length() {
    let body = VecBody::new(DIGITS.to_vec());
    let mut pass = BodyPass::open(&body).unwrap();
    let mut pieces = Vec::new();
    let passed = pass
        .visit_next(7, &mut scratch(3), |piece| {
            pieces.push(piece.to_vec());
            Ok::<(), SourceError>(())
        })
        .unwrap();
    assert_eq!(passed, 7);
    assert_eq!(pieces, [b"012".to_vec(), b"345".to_vec(), b"6".to_vec()]);
    assert_eq!(pass.next_byte(), 7);
}

#[test]
fn a_reader_that_hands_out_one_byte_per_read_still_fills_each_part() {
    let body = TrickleBody(DIGITS.to_vec());
    let mut pass = BodyPass::open(&body).unwrap();
    let mut sink = RecordingSink::default();
    let mut shared = scratch(4);
    assert_eq!(pass.copy_next(3, &mut sink, &mut shared).unwrap(), 3);
    assert_eq!(pass.copy_next(4, &mut sink, &mut shared).unwrap(), 4);
    assert_eq!(pass.copy_next(100, &mut sink, &mut shared).unwrap(), 3);
    assert_eq!(sink.bytes, DIGITS);
    assert!(sink.write_lens.iter().all(|&len| len == 1));
    assert!(pass.is_finished());
}

#[test]
fn a_host_failure_in_the_middle_of_a_part_keeps_its_kind_and_the_bytes_before_it() {
    let body = HostFailsBody {
        bytes: DIGITS.to_vec(),
        delivered: 6,
    };
    let mut pass = BodyPass::open(&body).unwrap();
    let mut sink = RecordingSink::default();
    let mut shared = scratch(4);
    assert_eq!(pass.copy_next(4, &mut sink, &mut shared).unwrap(), 4);
    let error = pass.copy_next(4, &mut sink, &mut shared).unwrap_err();
    assert!(
        matches!(
            &error,
            CopyError::Source(SourceError::Host { name, .. }) if name == "NotReadableError"
        ),
        "{error:?}"
    );
    assert_eq!(sink.bytes, &DIGITS[..6]);
}
