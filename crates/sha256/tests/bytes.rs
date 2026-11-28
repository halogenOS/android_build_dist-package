// SPDX-License-Identifier: GPL-3.0-only

//! The SHA-256 of bytes and bodies.

use sha256::Sha256Digest;

#[test]
fn the_bytes_are_the_digits_of_the_text_in_pairs() {
    let text = format!("00ff10abcdef{}", "0".repeat(52));
    let digest: Sha256Digest = text.parse().expect("64 lowercase hexadecimal digits");
    let bytes = digest.as_bytes();
    assert_eq!(bytes.len(), 32);
    assert!(bytes.starts_with(&[0x00, 0xff, 0x10, 0xab, 0xcd, 0xef]));
}
