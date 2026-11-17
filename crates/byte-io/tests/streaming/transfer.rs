// SPDX-License-Identifier: GPL-3.0-or-later

use std::num::NonZeroUsize;

use byte_io::{
    Body, CopyError, Scratch, SourceError, VecBody, copy_body, count_delivered, visit_pieces,
};

use crate::support::{DIGITS, DeclaredBody, FullSink, RecordingSink, digits_window};

fn scratch(len: usize) -> Scratch {
    Scratch::new(NonZeroUsize::new(len).unwrap())
}

fn copy_with_scratch(
    body: &dyn Body,
    scratch_len: usize,
) -> (Result<u64, CopyError>, RecordingSink) {
    let mut sink = RecordingSink::default();
    let copied = copy_body(body, &mut sink, &mut scratch(scratch_len));
    (copied, sink)
}

#[test]
fn a_scratch_smaller_than_the_body_copies_in_steps_of_its_length() {
    let (copied, sink) = copy_with_scratch(&VecBody::new(DIGITS.to_vec()), 4);
    assert_eq!(copied.unwrap(), 10);
    assert_eq!(sink.bytes, DIGITS);
    assert_eq!(sink.write_lens, [4, 4, 2]);
}

#[test]
fn a_scratch_larger_than_the_body_copies_it_in_one_step() {
    let (copied, sink) = copy_with_scratch(&VecBody::new(DIGITS.to_vec()), 64);
    assert_eq!(copied.unwrap(), 10);
    assert_eq!(sink.bytes, DIGITS);
    assert_eq!(sink.write_lens, [10]);
}

#[test]
fn a_scratch_as_long_as_the_body_copies_it_in_one_step() {
    let (copied, sink) = copy_with_scratch(&VecBody::new(DIGITS.to_vec()), 10);
    assert_eq!(copied.unwrap(), 10);
    assert_eq!(sink.write_lens, [10]);
}

#[test]
fn a_slice_of_a_source_is_copied_without_its_surroundings() {
    let body = digits_window(3, 5);
    let (copied, sink) = copy_with_scratch(&body, 2);
    assert_eq!(copied.unwrap(), 5);
    assert_eq!(sink.bytes, b"34567");
    assert_eq!(sink.write_lens, [2, 2, 1]);
}

#[test]
fn an_empty_body_writes_nothing() {
    let (copied, sink) = copy_with_scratch(&VecBody::new(Vec::new()), 4);
    assert_eq!(copied.unwrap(), 0);
    assert_eq!(sink.write_lens, []);
}

#[test]
fn copies_in_a_row_share_one_scratch_and_one_sink() {
    let mut sink = RecordingSink::default();
    let mut shared = scratch(3);
    let first = VecBody::new(b"abcd".to_vec());
    let second = VecBody::new(b"efg".to_vec());
    assert_eq!(copy_body(&first, &mut sink, &mut shared).unwrap(), 4);
    assert_eq!(copy_body(&second, &mut sink, &mut shared).unwrap(), 3);
    assert_eq!(sink.bytes, b"abcdefg");
}

#[test]
fn a_sink_failure_is_reported_as_the_sink_and_keeps_its_kind() {
    let copied = copy_body(
        &VecBody::new(DIGITS.to_vec()),
        &mut FullSink,
        &mut scratch(4),
    );
    let Err(CopyError::Sink(error)) = copied else {
        panic!("expected a sink error");
    };
    assert_eq!(error.kind(), std::io::ErrorKind::StorageFull);
}

#[test]
fn a_body_that_ends_early_is_an_error() {
    let body = DeclaredBody {
        declared: 12,
        bytes: DIGITS.to_vec(),
    };
    let (copied, _) = copy_with_scratch(&body, 4);
    assert!(matches!(
        copied,
        Err(CopyError::Source(SourceError::BodyEndedEarly {
            declared: 12,
            delivered: 10
        }))
    ));
}

#[test]
fn a_body_that_delivers_too_much_is_an_error_and_the_surplus_is_not_written() {
    let body = DeclaredBody {
        declared: 6,
        bytes: DIGITS.to_vec(),
    };
    let (copied, sink) = copy_with_scratch(&body, 4);
    assert!(matches!(
        copied,
        Err(CopyError::Source(SourceError::BodyExceedsLength {
            declared: 6
        }))
    ));
    assert_eq!(sink.bytes, b"0123");
}

fn pieces_of(body: &dyn Body, scratch_len: usize) -> Result<Vec<Vec<u8>>, SourceError> {
    let mut pieces = Vec::new();
    let _passed = visit_pieces(body, &mut scratch(scratch_len), |piece| {
        pieces.push(piece.to_vec());
        Ok::<(), SourceError>(())
    })?;
    Ok(pieces)
}

#[test]
fn visit_pieces_hands_out_pieces_of_at_most_the_scratch_length() {
    let body = VecBody::new(DIGITS.to_vec());
    assert_eq!(
        pieces_of(&body, 4).unwrap(),
        [b"0123".to_vec(), b"4567".to_vec(), b"89".to_vec()]
    );
}

#[test]
fn visit_pieces_returns_the_length_of_the_body() {
    let passed = visit_pieces(&VecBody::new(DIGITS.to_vec()), &mut scratch(4), |_piece| {
        Ok::<(), SourceError>(())
    });
    assert_eq!(passed.unwrap(), 10);
}

#[test]
fn visit_pieces_stops_at_the_first_error_of_the_visitor() {
    let mut seen = 0;
    let passed = visit_pieces(&VecBody::new(DIGITS.to_vec()), &mut scratch(4), |_piece| {
        seen += 1;
        Err::<(), std::io::Error>(std::io::ErrorKind::StorageFull.into())
    });
    assert_eq!(passed.unwrap_err().kind(), std::io::ErrorKind::StorageFull);
    assert_eq!(seen, 1);
}

#[test]
fn count_delivered_counts_what_a_reader_delivers_piece_by_piece() {
    let mut reader = DIGITS;
    let mut pieces = 0;

    let counted = count_delivered(&mut reader, &mut scratch(4), |_reader| pieces += 1);

    assert_eq!(counted.unwrap(), 10);
    assert_eq!(pieces, 3);
}

#[test]
fn count_delivered_counts_nothing_for_an_empty_reader() {
    let mut reader: &[u8] = &[];

    let counted = count_delivered(&mut reader, &mut scratch(4), |_reader| {
        panic!("an empty reader delivers no piece")
    });

    assert_eq!(counted.unwrap(), 0);
}

#[test]
fn count_delivered_shows_the_reader_after_each_piece() {
    let mut reader = DIGITS;
    let mut left = Vec::new();

    let counted = count_delivered(&mut reader, &mut scratch(4), |reader| {
        left.push(reader.len());
    });

    assert_eq!(counted.unwrap(), 10);
    assert_eq!(left, [6, 2, 0]);
}

#[test]
fn visit_pieces_refuses_a_body_that_ends_early() {
    let body = DeclaredBody {
        declared: 12,
        bytes: DIGITS.to_vec(),
    };
    assert!(matches!(
        pieces_of(&body, 4),
        Err(SourceError::BodyEndedEarly {
            declared: 12,
            delivered: 10
        })
    ));
}
