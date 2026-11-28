// SPDX-License-Identifier: GPL-3.0-only

/// The little-endian `u16` at byte `at` of `bytes`, none when it does not lie inside `bytes`.
#[must_use]
pub fn u16_le(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(*bytes.get(at..)?.first_chunk()?))
}

/// The little-endian `u32` at byte `at` of `bytes`, none when it does not lie inside `bytes`.
#[must_use]
pub fn u32_le(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*bytes.get(at..)?.first_chunk()?))
}
