// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: Zlib

//! Widenings into `usize` that the const tables can call, which cannot call `From`.

/// The `usize` of the unsigned integer whose little-endian bytes are `source`. A source wider than
/// `usize` fails the build.
const fn usize_from_le_bytes<const N: usize>(source: [u8; N]) -> usize {
    const { assert!(N <= size_of::<usize>()) };
    let mut bytes = [0; size_of::<usize>()];
    bytes.split_at_mut(N).0.copy_from_slice(&source);
    usize::from_le_bytes(bytes)
}

pub(crate) const fn usize_from_u8(value: u8) -> usize {
    usize_from_le_bytes([value])
}

pub(crate) const fn usize_from_u16(value: u16) -> usize {
    usize_from_le_bytes(value.to_le_bytes())
}
