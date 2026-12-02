// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use crate::read::{Fields, ZipReadError};
use crate::{ZIP64_END_LOCATOR, ZIP64_END_RECORD, ZIP64_EXTRA};

/// The number of bytes of a ZIP64 end of central directory locator (section 4.3.15).
pub(crate) const ZIP64_END_LOCATOR_LEN: usize = 20;
/// The number of bytes of the fixed fields of a ZIP64 end of central directory record, before its
/// extensible data (section 4.3.14).
pub(crate) const ZIP64_END_RECORD_LEN: usize = 56;
const LOCATOR_RECORD_OFFSET_AT: usize = 8;
const RECORD_COUNT_AT: usize = 32;
const RECORD_DIRECTORY_START_AT: usize = 48;

/// The values of a ZIP64 end of central directory record that a reader of the central directory
/// needs.
pub(crate) struct Zip64EndRecord {
    pub count: u64,
    pub start: u64,
}

/// Reads the ZIP64 end record of a zip whose bytes from `tail_start` to its end are `tail`, through
/// the locator that precedes the end record at `end_record_at` in `tail`.
pub(crate) fn read_zip64_end_record(
    tail: &[u8],
    tail_start: u64,
    end_record_at: usize,
) -> Result<Zip64EndRecord, ZipReadError> {
    let locator_at = end_record_at
        .checked_sub(ZIP64_END_LOCATOR_LEN)
        .ok_or(ZipReadError::Truncated)?;
    if Fields::at(tail, locator_at)?.u32()? != ZIP64_END_LOCATOR {
        return Err(ZipReadError::NoZip64EndRecord);
    }
    let record_offset = Fields::at(tail, locator_at + LOCATOR_RECORD_OFFSET_AT)?.u64()?;
    let record_at = record_offset
        .checked_sub(tail_start)
        .and_then(|at| usize::try_from(at).ok())
        .ok_or(ZipReadError::Truncated)?;
    if Fields::at(tail, record_at)?.u32()? != ZIP64_END_RECORD {
        return Err(ZipReadError::NoZip64EndRecord);
    }
    Ok(Zip64EndRecord {
        count: Fields::at(tail, record_at + RECORD_COUNT_AT)?.u64()?,
        start: Fields::at(tail, record_at + RECORD_DIRECTORY_START_AT)?.u64()?,
    })
}

/// The data of the ZIP64 extended information extra field in `extra`, the extra field of a central
/// header, or nothing when it has none (section 4.5.3).
pub(crate) fn zip64_extra_values(extra: &[u8]) -> &[u8] {
    let mut fields = Fields { rest: extra };
    std::iter::from_fn(|| {
        let id = fields.u16().ok()?;
        let len = fields.u16().ok()?;
        Some((id, fields.take(usize::from(len)).ok()?))
    })
    .find_map(|(id, data)| (id == ZIP64_EXTRA).then_some(data))
    .unwrap_or_default()
}
