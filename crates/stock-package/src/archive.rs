// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::io::BufReader;
use std::rc::Rc;

use byte_io::{ByteSource, SliceSource, SourceCursor, SourceError, clamp_len, to_len};
use update_metadata::PAYLOAD_ENTRY;
use zip::result::ZipError;
use zip::{CompressionMethod, ZipArchive};
use zip_records::LONGEST_END_RECORD_LEN;

use crate::PackageArchiveError;

pub type PackageArchive = ZipArchive<BufReader<SourceCursor>>;

/// Opens the zip archive of the OTA package `package`. The archive reads the end of the package,
/// where its end records lie, once.
///
/// # Errors
///
/// Fails when the end of `package` cannot be read or `package` is not a zip archive.
pub fn open_package_archive(
    package: &Rc<dyn ByteSource>,
) -> Result<PackageArchive, PackageArchiveError> {
    let with_tail = PackageWithTail::read(Rc::clone(package)).map_err(PackageArchiveError::Read)?;
    let input = BufReader::with_capacity(
        LONGEST_END_RECORD_LEN,
        SourceCursor::new(Rc::new(with_tail)),
    );
    ZipArchive::new(input).map_err(PackageArchiveError::Zip)
}

pub struct PayloadEntry {
    pub bytes: SliceSource,
    pub crc32: u32,
}

/// The payload entry of `archive`, the zip archive of the OTA package `package`.
///
/// # Errors
///
/// Fails when `archive` has no payload entry or stores it compressed, or when the entry does not
/// lie inside `package`.
pub fn find_payload_entry(
    archive: &mut PackageArchive,
    package: Rc<dyn ByteSource>,
) -> Result<PayloadEntry, PackageArchiveError> {
    let entry = archive
        .by_name_raw(PAYLOAD_ENTRY.as_bytes())
        .map_err(|error| match error {
            ZipError::FileNotFound => PackageArchiveError::PayloadMissing,
            error => PackageArchiveError::Zip(error),
        })?;
    if entry.compression() != CompressionMethod::Stored {
        return Err(PackageArchiveError::PayloadCompressed);
    }
    let start = entry
        .data_start()
        .ok_or(PackageArchiveError::Zip(ZipError::InvalidArchive(
            "the archive gives no start of the data of payload.bin".into(),
        )))?;
    let (len, crc32) = (entry.size(), entry.crc32());
    drop(entry);
    let bytes = SliceSource::new(package, start, len).map_err(PackageArchiveError::Read)?;
    Ok(PayloadEntry { bytes, crc32 })
}

struct PackageWithTail {
    package: Rc<dyn ByteSource>,
    tail_start: u64,
    tail: Vec<u8>,
}

impl PackageWithTail {
    fn read(package: Rc<dyn ByteSource>) -> Result<Self, SourceError> {
        let tail_start = package.len().saturating_sub(to_len(LONGEST_END_RECORD_LEN));
        let tail = package.read_exactly(tail_start, package.len() - tail_start)?;
        Ok(Self {
            package,
            tail_start,
            tail,
        })
    }

    fn tail_from(&self, offset: u64) -> Option<&[u8]> {
        let start = usize::try_from(offset.checked_sub(self.tail_start)?).ok()?;
        self.tail.get(start..)
    }
}

impl ByteSource for PackageWithTail {
    fn len(&self) -> u64 {
        self.package.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), SourceError> {
        self.ensure_range(offset, to_len(buf.len()))?;
        match self.tail_from(offset) {
            Some(tail) => buf.copy_from_slice(&tail[..buf.len()]),
            None => self.package.read_at(offset, buf)?,
        }
        Ok(())
    }

    fn read_up_to(&self, offset: u64, len: u64) -> Result<Vec<u8>, SourceError> {
        self.ensure_range(offset, len)?;
        match self.tail_from(offset) {
            Some(tail) => Ok(tail[..clamp_len(len, tail.len())].to_vec()),
            None => self.package.read_up_to(offset, len),
        }
    }
}
