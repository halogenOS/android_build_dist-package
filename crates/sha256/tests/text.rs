// SPDX-License-Identifier: GPL-3.0-only

//! The reading and writing of a SHA-256 as text.

use sha256::{DigestError, Sha256Digest};

fn read(text: &str) -> Result<Sha256Digest, DigestError> {
    text.parse()
}

#[test]
fn a_character_outside_the_alphabet_fails_whatever_the_length() {
    let accented = format!("{}é", "a".repeat(63));
    for text in ["ABC", "é", accented.as_str()] {
        assert_eq!(read(text), Err(DigestError::NotLowercaseHex), "{text}");
    }
}

#[test]
fn lowercase_digits_of_another_count_fail_with_that_count() {
    assert_eq!(read("abc"), Err(DigestError::Length { len: 3 }));
}
