// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::rc::Rc;

use byte_io::{ByteSource, SliceSource, to_len};
use update_metadata::PAYLOAD_ENTRY;
use zip_records::{
    CentralHeader, LOCAL_HEADER_LEN, LONGEST_END_RECORD_LEN, STORED, central_directory_start,
    local_data_offset, read_central_directory,
};

use crate::PackageArchiveError;

pub struct PayloadEntry {
    pub bytes: SliceSource,
    pub crc32: u32,
}

/// The payload entry of the OTA package `package`. It reads the end of the package, which holds
/// the central directory of its zip archive, and the local header of the entry.
///
/// # Errors
///
/// Fails when `package` cannot be read, is not a zip archive, has no payload entry or stores it
/// compressed, or when the entry does not lie inside `package`.
pub fn find_payload_entry(
    package: Rc<dyn ByteSource>,
) -> Result<PayloadEntry, PackageArchiveError> {
    let end = PackageEnd::read(&*package)?;
    let header = end.payload_header()?;
    if header.method != STORED {
        return Err(PackageArchiveError::PayloadCompressed);
    }
    let local_offset = u64::from(header.local_offset);
    let data_offset = match end.bytes_from(local_offset) {
        Some(local) => local_data_offset(local),
        None => local_data_offset(
            &package
                .read_exactly(local_offset, to_len(LOCAL_HEADER_LEN))
                .map_err(PackageArchiveError::Read)?,
        ),
    }
    .map_err(PackageArchiveError::Zip)?;
    let bytes = SliceSource::new(
        package,
        local_offset + to_len(data_offset),
        u64::from(header.compressed_size),
    )
    .map_err(PackageArchiveError::Read)?;
    Ok(PayloadEntry {
        bytes,
        crc32: header.crc32,
    })
}

/// The bytes of a package from the start of its central directory, or from the start of the
/// longest end record where the directory starts later, to its end.
struct PackageEnd {
    bytes: Vec<u8>,
    start: u64,
}

impl PackageEnd {
    fn read(package: &dyn ByteSource) -> Result<Self, PackageArchiveError> {
        let len = package.len();
        let read_from = |start| {
            package
                .read_exactly(start, len - start)
                .map(|bytes| Self { bytes, start })
                .map_err(PackageArchiveError::Read)
        };
        let tail = read_from(len.saturating_sub(to_len(LONGEST_END_RECORD_LEN)))?;
        let directory_start =
            central_directory_start(&tail.bytes).map_err(PackageArchiveError::Zip)?;
        if directory_start < tail.start {
            read_from(directory_start)
        } else {
            Ok(tail)
        }
    }

    fn payload_header(&self) -> Result<PayloadHeader, PackageArchiveError> {
        read_central_directory(&self.bytes, self.start)
            .map_err(PackageArchiveError::Zip)?
            .entries
            .iter()
            .find_map(|entry| match entry.header() {
                Ok(header) if header.name != PAYLOAD_ENTRY.as_bytes() => None,
                read => Some(read.map(|header| PayloadHeader::of(&header))),
            })
            .ok_or(PackageArchiveError::PayloadMissing)?
            .map_err(PackageArchiveError::Zip)
    }

    /// The bytes from `offset` on, when they lie in the bytes read.
    fn bytes_from(&self, offset: u64) -> Option<&[u8]> {
        let at = usize::try_from(offset.checked_sub(self.start)?).ok()?;
        self.bytes.get(at..)
    }
}

/// The fields of the central header of the payload entry that locate its data.
struct PayloadHeader {
    method: u16,
    crc32: u32,
    compressed_size: u32,
    local_offset: u32,
}

impl PayloadHeader {
    fn of(header: &CentralHeader<'_>) -> Self {
        Self {
            method: header.method,
            crc32: header.crc32,
            compressed_size: header.compressed_size,
            local_offset: header.local_offset,
        }
    }
}
