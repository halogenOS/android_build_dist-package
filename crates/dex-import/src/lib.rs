// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

//! The jar installed by the build for a jar of dex files, with its stored dex files aligned to 4
//! bytes.

#![forbid(unsafe_code)]

mod copy;
mod error;

use crate::copy::{CopiedEntry, copy_entries};
pub use crate::error::DexImportError;

use zip_records::{
    CENTRAL_HEADER, CENTRAL_HEADER_LEN, DATA_DESCRIPTOR, EMPTY_COMMENT_LEN, END_RECORD,
    LOCAL_HEADER, LOCAL_HEADER_LEN, NO_INTERNAL_ATTRIBUTES, ONLY_DISK_NUMBER, ZIP64_MARK,
    read_entries,
};

const DATA_DESCRIPTOR_FLAG: u16 = 0x8;
const STORED: u16 = 0;
const DEX_ALIGNMENT: usize = 4;

/// The jar that the build installs for `jar`: its entries copied with stored dex files aligned to 4
/// bytes.
///
/// # Errors
///
/// Fails when the central directory of `jar` cannot be read, when two entries have the same name,
/// when a dex file is compressed, when an extra field gets too long, or when the jar needs ZIP64
/// records.
pub fn installed_dex_import_jar(jar: &[u8]) -> Result<Vec<u8>, DexImportError> {
    let entries = copy_entries(read_entries(jar).map_err(DexImportError::Read)?)?;
    let mut out = Vec::with_capacity(jar.len());
    let mut local_offsets = Vec::with_capacity(entries.len());
    for entry in &entries {
        local_offsets.push(fit_u32(out.len())?);
        write_local_record(&mut out, entry)?;
    }
    let central_start = out.len();
    for (entry, offset) in entries.iter().zip(local_offsets) {
        write_central_header(&mut out, entry, offset)?;
    }
    let central_size = out.len() - central_start;
    let count = u16::try_from(entries.len()).map_err(|_| DexImportError::Zip64)?;
    put_u32(&mut out, END_RECORD);
    put_u16(&mut out, ONLY_DISK_NUMBER);
    put_u16(&mut out, ONLY_DISK_NUMBER);
    put_u16(&mut out, count);
    put_u16(&mut out, count);
    put_u32(&mut out, fit_u32(central_size)?);
    put_u32(&mut out, fit_u32(central_start)?);
    put_u16(&mut out, EMPTY_COMMENT_LEN);
    Ok(out)
}

fn write_local_record(out: &mut Vec<u8>, copied: &CopiedEntry<'_>) -> Result<(), DexImportError> {
    let entry = &copied.entry;
    let mut extra = copied.extra.clone();
    if entry.method == STORED && !is_directory(entry.name, entry.uncompressed_size) {
        let data_start = out.len() + LOCAL_HEADER_LEN + entry.name.len() + extra.len();
        let padding = (DEX_ALIGNMENT - data_start % DEX_ALIGNMENT) % DEX_ALIGNMENT;
        extra.resize(extra.len() + padding, 0);
    }
    put_u32(out, LOCAL_HEADER);
    put_u16(out, entry.reader_version);
    put_u16(out, entry.flags);
    put_u16(out, entry.method);
    put_u16(out, entry.modified_time);
    put_u16(out, entry.modified_date);
    put_u32(out, entry.crc32);
    put_u32(out, fit_u32(entry.compressed_size)?);
    put_u32(out, fit_u32(entry.uncompressed_size)?);
    put_u16(out, entry.name_len);
    put_u16(out, copied.extra_len(&extra)?);
    out.extend_from_slice(entry.name);
    out.extend_from_slice(&extra);
    out.extend_from_slice(entry.data);
    if entry.flags & DATA_DESCRIPTOR_FLAG != 0 {
        put_u32(out, DATA_DESCRIPTOR);
        put_u32(out, entry.crc32);
        put_u32(out, fit_u32(entry.compressed_size)?);
        put_u32(out, fit_u32(entry.uncompressed_size)?);
    }
    Ok(())
}

fn write_central_header(
    out: &mut Vec<u8>,
    copied: &CopiedEntry<'_>,
    offset: u32,
) -> Result<(), DexImportError> {
    let entry = &copied.entry;
    let start = out.len();
    put_u32(out, CENTRAL_HEADER);
    put_u16(out, entry.creator_version);
    put_u16(out, entry.reader_version);
    put_u16(out, entry.flags);
    put_u16(out, entry.method);
    put_u16(out, entry.modified_time);
    put_u16(out, entry.modified_date);
    put_u32(out, entry.crc32);
    put_u32(out, fit_u32(entry.compressed_size)?);
    put_u32(out, fit_u32(entry.uncompressed_size)?);
    put_u16(out, entry.name_len);
    put_u16(out, copied.extra_len(&copied.extra)?);
    put_u16(out, entry.comment_len);
    put_u16(out, ONLY_DISK_NUMBER);
    put_u16(out, NO_INTERNAL_ATTRIBUTES);
    put_u32(out, entry.external_attributes);
    put_u32(out, offset);
    debug_assert_eq!(out.len() - start, CENTRAL_HEADER_LEN);
    out.extend_from_slice(entry.name);
    out.extend_from_slice(&copied.extra);
    out.extend_from_slice(entry.comment);
    Ok(())
}

fn is_directory(name: &[u8], uncompressed_size: u64) -> bool {
    uncompressed_size == 0 && matches!(name.last(), Some(b'/' | b'\\'))
}

fn fit_u32(value: impl TryInto<u32>) -> Result<u32, DexImportError> {
    value
        .try_into()
        .ok()
        .filter(|&value| value != ZIP64_MARK)
        .ok_or(DexImportError::Zip64)
}

fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}
