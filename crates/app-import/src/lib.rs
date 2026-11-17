// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-or-later

#![forbid(unsafe_code)]

mod error;

use std::io::Read;

pub use crate::error::AppImportError;
use flate2::read::DeflateDecoder;
use zip_records::{CentralEntry, DATA_DESCRIPTOR, LOCAL_HEADER, read_entries};
use zlib_deflate::{Level, deflate};

const STORED: u16 = 0;
const DEFLATED: u16 = 8;
const STORED_VERSION: u16 = 10;
const DEFLATED_VERSION: u16 = 20;
const UTF8_FLAG: u16 = 0x800;
const DATA_DESCRIPTOR_FLAG: u16 = 0x8;
const DOS_TIME: u16 = 0;
const DOS_DATE: u16 = (2009 - 1980) << 9 | 1 << 5 | 1;
const JAR_MAGIC: [u8; 4] = [0xfe, 0xca, 0, 0];
const ALIGNMENT_EXTRA_ID: u16 = 0xd935;
const ALIGNMENT_EXTRA_LEN: usize = 6;
const DEFAULT_ALIGNMENT: usize = 4;
const LIBRARY_ALIGNMENT: usize = 16384;
const LIBRARY_SUFFIX: &[u8] = b".so";

pub fn signed_apk_entries(apk: &[u8]) -> Result<Vec<u8>, AppImportError> {
    let mut entries: Vec<CentralEntry<'_>> = read_entries(apk)
        .map_err(AppImportError::Read)?
        .into_iter()
        .filter(|entry| !entry.name.ends_with(b"/"))
        .collect();
    entries.sort_by(|a, b| (a.method != STORED, a.name).cmp(&(b.method != STORED, b.name)));
    let mut out = Vec::with_capacity(apk.len());
    for (index, entry) in entries.iter().enumerate() {
        let first_extra: &[u8] = if index == 0 { &JAR_MAGIC } else { &[] };
        match entry.method {
            STORED => write_stored(&mut out, entry, first_extra),
            DEFLATED => write_deflated(&mut out, entry, first_extra)?,
            method => {
                return Err(AppImportError::Method {
                    name: entry.display_name(),
                    method,
                });
            }
        }
    }
    Ok(out)
}

fn write_stored(out: &mut Vec<u8>, entry: &CentralEntry<'_>, first_extra: &[u8]) {
    let alignment = if entry.name.ends_with(LIBRARY_SUFFIX) {
        LIBRARY_ALIGNMENT
    } else {
        DEFAULT_ALIGNMENT
    };
    let padding_start = out.len()
        + zip_records::LOCAL_HEADER_LEN
        + entry.name.len()
        + first_extra.len()
        + ALIGNMENT_EXTRA_LEN;
    let padding = (alignment - padding_start % alignment) % alignment;
    let mut extra = first_extra.to_vec();
    extra.extend_from_slice(&ALIGNMENT_EXTRA_ID.to_le_bytes());
    extra.extend_from_slice(&to_u16(2 + padding).to_le_bytes());
    extra.extend_from_slice(&to_u16(alignment).to_le_bytes());
    extra.resize(extra.len() + padding, 0);
    put_local_header(
        out,
        &LocalHeader {
            version: STORED_VERSION,
            flags: UTF8_FLAG,
            method: STORED,
            crc32: entry.crc32,
            compressed_size: entry.uncompressed_size,
            uncompressed_size: entry.uncompressed_size,
        },
        entry.name,
        &extra,
    );
    out.extend_from_slice(entry.data);
}

fn write_deflated(
    out: &mut Vec<u8>,
    entry: &CentralEntry<'_>,
    first_extra: &[u8],
) -> Result<(), AppImportError> {
    let name = || entry.display_name();
    let mut data = Vec::new();
    let _inflated_len = DeflateDecoder::new(entry.data)
        .read_to_end(&mut data)
        .map_err(|source| AppImportError::Inflate {
            name: name(),
            source,
        })?;
    let deflated = deflate(&data, Level::Nine);
    let compressed_size =
        u32::try_from(deflated.len()).map_err(|_| AppImportError::Zip64 { name: name() })?;
    put_local_header(
        out,
        &LocalHeader {
            version: DEFLATED_VERSION,
            flags: UTF8_FLAG | DATA_DESCRIPTOR_FLAG,
            method: DEFLATED,
            crc32: 0,
            compressed_size: 0,
            uncompressed_size: 0,
        },
        entry.name,
        first_extra,
    );
    out.extend_from_slice(&deflated);
    out.extend_from_slice(&DATA_DESCRIPTOR.to_le_bytes());
    out.extend_from_slice(&entry.crc32.to_le_bytes());
    out.extend_from_slice(&compressed_size.to_le_bytes());
    out.extend_from_slice(&entry.uncompressed_size.to_le_bytes());
    Ok(())
}

struct LocalHeader {
    version: u16,
    flags: u16,
    method: u16,
    crc32: u32,
    compressed_size: u32,
    uncompressed_size: u32,
}

fn put_local_header(out: &mut Vec<u8>, header: &LocalHeader, name: &[u8], extra: &[u8]) {
    out.extend_from_slice(&LOCAL_HEADER.to_le_bytes());
    out.extend_from_slice(&header.version.to_le_bytes());
    out.extend_from_slice(&header.flags.to_le_bytes());
    out.extend_from_slice(&header.method.to_le_bytes());
    out.extend_from_slice(&DOS_TIME.to_le_bytes());
    out.extend_from_slice(&DOS_DATE.to_le_bytes());
    out.extend_from_slice(&header.crc32.to_le_bytes());
    out.extend_from_slice(&header.compressed_size.to_le_bytes());
    out.extend_from_slice(&header.uncompressed_size.to_le_bytes());
    out.extend_from_slice(&to_u16(name.len()).to_le_bytes());
    out.extend_from_slice(&to_u16(extra.len()).to_le_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(extra);
}

fn to_u16(len: usize) -> u16 {
    u16::try_from(len).expect("a name or an extra field written here fits 16 bits")
}
