// SPDX-License-Identifier: GPL-3.0-only

/// Writes `value` into `bytes` from byte `at`.
pub fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
    bytes[at..at + value.len()].copy_from_slice(value);
}

/// Writes `value` little-endian into `bytes` from byte `at`.
pub fn put_u16(bytes: &mut [u8], at: usize, value: u16) {
    put(bytes, at, &value.to_le_bytes());
}

/// Writes `value` little-endian into `bytes` from byte `at`.
pub fn put_u32(bytes: &mut [u8], at: usize, value: u32) {
    put(bytes, at, &value.to_le_bytes());
}

/// Writes `value` little-endian into `bytes` from byte `at`.
pub fn put_u64(bytes: &mut [u8], at: usize, value: u64) {
    put(bytes, at, &value.to_le_bytes());
}

/// `value` as a `u16`.
///
/// # Panics
///
/// Panics when `value` is more than `u16::MAX`.
#[must_use]
pub fn to_u16(value: usize) -> u16 {
    u16::try_from(value).expect("the value fits in 16 bits")
}

/// `value` as a `u32`.
///
/// # Panics
///
/// Panics when `value` is more than `u32::MAX`.
#[must_use]
pub fn to_u32(value: usize) -> u32 {
    u32::try_from(value).expect("the value fits in 32 bits")
}

/// `len` bytes from a xorshift generator started at `seed`, which LZ4 does not compress.
#[must_use]
pub fn incompressible(len: usize, seed: u64) -> Vec<u8> {
    let mut state = (seed << 1) | 1;
    let mut bytes = Vec::with_capacity(len);
    while bytes.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        bytes.extend_from_slice(&state.to_le_bytes());
    }
    bytes.truncate(len);
    bytes
}
