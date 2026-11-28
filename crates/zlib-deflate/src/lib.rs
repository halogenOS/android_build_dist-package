// SPDX-FileCopyrightText: 1995-2026 Jean-loup Gailly and Mark Adler
// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: Zlib
// Altered from deflate.c and trees.c of zlib 1.3.2: ported to Rust for the settings of signapk.

//! Raw deflate, byte for byte as zlib 1.3.2 writes it at the levels used by signapk.

#![forbid(unsafe_code)]

mod block;
mod deflate;
mod huffman;
mod level;
mod tables;
mod widen;

pub use level::Level;

/// `input` as one raw deflate stream, compressed at `level` with the lazy matching of zlib.
#[must_use]
pub fn deflate(input: &[u8], level: Level) -> Vec<u8> {
    deflate::Deflater::new(input, level).deflate_slow()
}
