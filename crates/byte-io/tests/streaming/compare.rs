// SPDX-License-Identifier: GPL-3.0-or-later

use std::num::NonZeroUsize;

use byte_io::{Body, ComparisonBuffers, SourceError, VecBody, first_difference};

use crate::support::{DIGITS, DeclaredBody, digits_window};

fn buffers(piece_len: usize) -> ComparisonBuffers {
    ComparisonBuffers::new(NonZeroUsize::new(piece_len).unwrap())
}

fn difference_with_step(left: &dyn Body, right: &dyn Body, step: usize) -> Option<u64> {
    first_difference(left, right, &mut buffers(step)).unwrap()
}

fn body(bytes: &[u8]) -> VecBody {
    VecBody::new(bytes.to_vec())
}

#[test]
fn bodies_with_the_same_bytes_do_not_differ() {
    assert_eq!(difference_with_step(&body(DIGITS), &body(DIGITS), 4), None);
}

#[test]
fn two_empty_bodies_do_not_differ() {
    assert_eq!(difference_with_step(&body(b""), &body(b""), 4), None);
}

#[test]
fn a_difference_in_the_first_piece_is_found_at_its_offset() {
    assert_eq!(
        difference_with_step(&body(b"abcdef"), &body(b"abXdef"), 4),
        Some(2)
    );
}

#[test]
fn a_difference_behind_the_first_piece_is_found_at_its_offset() {
    assert_eq!(
        difference_with_step(&body(b"abcdefgh"), &body(b"abcdefgX"), 3),
        Some(7)
    );
}

#[test]
fn bodies_of_one_length_that_end_on_a_piece_boundary_do_not_differ() {
    assert_eq!(
        difference_with_step(&body(b"abcdef"), &body(b"abcdef"), 3),
        None
    );
}

#[test]
fn the_shorter_body_is_the_difference_when_it_is_the_start_of_the_other() {
    assert_eq!(
        difference_with_step(&body(b"abcd"), &body(b"abcdefg"), 3),
        Some(4)
    );
    assert_eq!(
        difference_with_step(&body(b"abcdefg"), &body(b"abcd"), 3),
        Some(4)
    );
}

#[test]
fn an_empty_body_differs_from_a_body_with_bytes_at_the_start() {
    assert_eq!(difference_with_step(&body(b""), &body(b"a"), 4), Some(0));
}

#[test]
fn a_window_of_a_source_is_compared_without_its_surroundings() {
    assert_eq!(
        difference_with_step(&digits_window(3, 4), &body(b"3456"), 2),
        None
    );
    assert_eq!(
        difference_with_step(&digits_window(3, 4), &body(b"3406"), 2),
        Some(2)
    );
}

#[test]
fn a_body_that_ends_before_its_declared_length_is_an_error() {
    let short = DeclaredBody {
        declared: 6,
        bytes: b"abc".to_vec(),
    };

    let result = first_difference(&short, &body(b"abcdef"), &mut buffers(1));

    assert!(matches!(
        result,
        Err(SourceError::BodyEndedEarly {
            declared: 6,
            delivered: 3
        })
    ));
}

#[test]
fn comparisons_in_a_row_share_one_pair_of_buffers() {
    let mut shared = buffers(3);
    let first = first_difference(&body(b"abcdefgh"), &body(b"abcdefgX"), &mut shared);
    let second = first_difference(&body(b"ab"), &body(b"ab"), &mut shared);
    assert_eq!(first.unwrap(), Some(7));
    assert_eq!(second.unwrap(), None);
}
