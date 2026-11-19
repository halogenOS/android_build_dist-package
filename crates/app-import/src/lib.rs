// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

#![forbid(unsafe_code)]

mod error;

use std::io::Read;

pub use crate::error::AppImportError;
use flate2::read::DeflateDecoder;
use zip_records::{
    CENTRAL_HEADER, CentralEntry, DATA_DESCRIPTOR, EMPTY_COMMENT_LEN, LOCAL_HEADER,
    NO_INTERNAL_ATTRIBUTES, ONLY_DISK_NUMBER, ZIP64_MARK, read_entries,
};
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
const UNIX_HOST: u16 = 3;
const MADE_ON_UNIX: u16 = UNIX_HOST << 8;

/// The entries that signapk writes for the entries of an APK, before the files it adds to sign it.
pub struct SignedApkEntries {
    /// The local records from the start of the APK.
    pub records: Vec<u8>,
    /// The entries of the central directory for those records.
    pub directory: Vec<u8>,
}

/// The records and central directory entries that signapk writes for the entries of `apk`.
///
/// # Errors
///
/// Fails when the central directory of `apk` cannot be read, when an entry is neither stored nor
/// deflated, when a deflated entry cannot be inflated, or when an entry needs ZIP64 records.
pub fn signed_apk_entries(apk: &[u8]) -> Result<SignedApkEntries, AppImportError> {
    let mut entries: Vec<CentralEntry<'_>> = read_entries(apk)
        .map_err(AppImportError::Read)?
        .into_iter()
        .filter(|entry| !entry.name.ends_with(b"/"))
        .collect();
    entries.sort_by(|a, b| (a.method != STORED, a.name).cmp(&(b.method != STORED, b.name)));
    let mut written = SignedApkEntries {
        records: Vec::with_capacity(apk.len()),
        directory: Vec::new(),
    };
    for (index, entry) in entries.iter().enumerate() {
        let first_extra: &[u8] = if index == 0 { &JAR_MAGIC } else { &[] };
        match entry.method {
            STORED => write_stored(&mut written, entry, first_extra)?,
            DEFLATED => write_deflated(&mut written, entry, first_extra)?,
            method => {
                return Err(AppImportError::Method {
                    name: entry.display_name(),
                    method,
                });
            }
        }
    }
    Ok(written)
}

fn write_stored(
    written: &mut SignedApkEntries,
    entry: &CentralEntry<'_>,
    first_extra: &[u8],
) -> Result<(), AppImportError> {
    let alignment = if entry.name.ends_with(LIBRARY_SUFFIX) {
        LIBRARY_ALIGNMENT
    } else {
        DEFAULT_ALIGNMENT
    };
    let padding_start = written.records.len()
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
    let header = LocalHeader {
        version: STORED_VERSION,
        flags: UTF8_FLAG,
        method: STORED,
        crc32: entry.crc32,
        compressed_size: entry.uncompressed_size,
        uncompressed_size: entry.uncompressed_size,
    };
    let local_offset = local_offset(written, entry)?;
    put_local_header(&mut written.records, &header, entry.name, &extra);
    written.records.extend_from_slice(entry.data);
    put_directory_entry(
        &mut written.directory,
        &DirectoryFields {
            header,
            permissions: unix_permissions(entry),
            local_offset,
        },
        entry.name,
        &extra,
    );
    Ok(())
}

fn write_deflated(
    written: &mut SignedApkEntries,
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
    let header = LocalHeader {
        version: DEFLATED_VERSION,
        flags: UTF8_FLAG | DATA_DESCRIPTOR_FLAG,
        method: DEFLATED,
        crc32: 0,
        compressed_size: 0,
        uncompressed_size: 0,
    };
    let local_offset = local_offset(written, entry)?;
    let records = &mut written.records;
    put_local_header(records, &header, entry.name, first_extra);
    records.extend_from_slice(&deflated);
    records.extend_from_slice(&DATA_DESCRIPTOR.to_le_bytes());
    records.extend_from_slice(&entry.crc32.to_le_bytes());
    records.extend_from_slice(&compressed_size.to_le_bytes());
    records.extend_from_slice(&entry.uncompressed_size.to_le_bytes());
    put_directory_entry(
        &mut written.directory,
        &DirectoryFields {
            header: LocalHeader {
                crc32: entry.crc32,
                compressed_size,
                uncompressed_size: entry.uncompressed_size,
                ..header
            },
            permissions: None,
            local_offset,
        },
        entry.name,
        first_extra,
    );
    Ok(())
}

#[derive(Clone, Copy)]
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

/// The values of an entry of the central directory, with the CRC-32 and sizes of its data.
struct DirectoryFields {
    header: LocalHeader,
    /// The Unix mode, which signapk copies from the entry of the source APK.
    permissions: Option<u16>,
    local_offset: u32,
}

fn put_directory_entry(out: &mut Vec<u8>, fields: &DirectoryFields, name: &[u8], extra: &[u8]) {
    let header = &fields.header;
    let (made_by, external_attributes) = match fields.permissions {
        Some(mode) => (MADE_ON_UNIX | header.version, u32::from(mode) << 16),
        None => (header.version, 0),
    };
    out.extend_from_slice(&CENTRAL_HEADER.to_le_bytes());
    out.extend_from_slice(&made_by.to_le_bytes());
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
    out.extend_from_slice(&EMPTY_COMMENT_LEN.to_le_bytes());
    out.extend_from_slice(&ONLY_DISK_NUMBER.to_le_bytes());
    out.extend_from_slice(&NO_INTERNAL_ATTRIBUTES.to_le_bytes());
    out.extend_from_slice(&external_attributes.to_le_bytes());
    out.extend_from_slice(&fields.local_offset.to_le_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(extra);
}

fn unix_permissions(entry: &CentralEntry<'_>) -> Option<u16> {
    let [_, _, low, high] = entry.external_attributes.to_le_bytes();
    (entry.creator_version >> 8 == UNIX_HOST).then_some(u16::from_le_bytes([low, high]))
}

fn local_offset(
    written: &SignedApkEntries,
    entry: &CentralEntry<'_>,
) -> Result<u32, AppImportError> {
    u32::try_from(written.records.len())
        .ok()
        .filter(|&offset| offset != ZIP64_MARK)
        .ok_or_else(|| AppImportError::Zip64 {
            name: entry.display_name(),
        })
}

fn to_u16(len: usize) -> u16 {
    u16::try_from(len).expect("a name or an extra field written here fits 16 bits")
}
