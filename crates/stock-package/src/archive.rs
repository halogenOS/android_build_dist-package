// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::rc::Rc;

use byte_io::{ByteSource, SliceSource, to_len};
use update_metadata::PAYLOAD_ENTRY;
use zip_records::{
    CentralDirectory, CentralHeader, EntryContents, LOCAL_HEADER_LEN, LONGEST_END_RECORD_LEN,
    STORED, central_directory_start, local_data_offset, read_central_directory,
};

use crate::PackageArchiveError;

/// The data of the payload entry of an OTA package, with the CRC-32 listed by its zip archive.
pub struct PayloadEntry {
    /// The bytes of `payload.bin`, which the package stores as they are.
    pub bytes: SliceSource,
    /// The CRC-32 of `payload.bin` in the central directory of the package.
    pub crc32: u32,
}

/// The zip archive of an OTA package, read from the end of the package, which contains its central
/// directory. The data of an entry is read from the package when it is asked for.
pub struct PackageArchive {
    package: Rc<dyn ByteSource>,
    /// The bytes of the package from the start of its central directory, or from the start of the
    /// longest end record where the directory starts later, to its end.
    end: Vec<u8>,
    end_start: u64,
}

impl PackageArchive {
    /// Reads the central directory of the zip archive `package`.
    ///
    /// # Errors
    ///
    /// Fails when `package` cannot be read, or does not have an end record of a central directory
    /// readable by this reader.
    pub fn read(package: Rc<dyn ByteSource>) -> Result<Self, PackageArchiveError> {
        let len = package.len();
        let read_from = |start| {
            package
                .read_exactly(start, len - start)
                .map_err(PackageArchiveError::Read)
        };
        let tail_start = len.saturating_sub(to_len(LONGEST_END_RECORD_LEN));
        let tail = read_from(tail_start)?;
        let directory_start = central_directory_start(&tail).map_err(PackageArchiveError::Zip)?;
        let (end, end_start) = if directory_start < tail_start {
            (read_from(directory_start)?, directory_start)
        } else {
            (tail, tail_start)
        };
        Ok(Self {
            package,
            end,
            end_start,
        })
    }

    /// The comment of the end record of the archive.
    ///
    /// # Errors
    ///
    /// Fails when the central directory cannot be read.
    pub fn comment(&self) -> Result<&[u8], PackageArchiveError> {
        Ok(self.directory()?.comment)
    }

    /// The names of the entries in the order of the central directory, with bytes that are not
    /// UTF-8 replaced.
    ///
    /// # Errors
    ///
    /// Fails when the central directory or the header of an entry cannot be read.
    pub fn entry_names(&self) -> Result<Vec<String>, PackageArchiveError> {
        self.directory()?
            .entries
            .iter()
            .map(|entry| {
                entry
                    .header()
                    .map(|header| String::from_utf8_lossy(header.name).into_owned())
                    .map_err(PackageArchiveError::Zip)
            })
            .collect()
    }

    /// The file of the entry `name`, inflated when it is deflated, none when the archive does not
    /// have such an entry.
    ///
    /// # Errors
    ///
    /// Fails when the central directory or the entry cannot be read, or when the entry is neither
    /// stored nor deflated or cannot be inflated.
    pub fn read_entry(&self, name: &str) -> Result<Option<Vec<u8>>, PackageArchiveError> {
        let Some(header) = self.header(name)? else {
            return Ok(None);
        };
        let data = self
            .entry_data(&header)?
            .read_exactly(0, u64::from(header.compressed_size))
            .map_err(PackageArchiveError::Read)?;
        let contents =
            header
                .entry(&data)
                .contents()
                .map_err(|source| PackageArchiveError::Contents {
                    name: name.to_owned(),
                    source,
                })?;
        Ok(Some(match contents {
            EntryContents::Stored(bytes) => bytes.to_vec(),
            EntryContents::Deflated(bytes) => bytes,
        }))
    }

    /// The payload entry of the package.
    ///
    /// # Errors
    ///
    /// Fails when the central directory cannot be read, does not have a payload entry or stores it
    /// compressed, or when the entry does not lie inside the package.
    pub fn payload_entry(&self) -> Result<PayloadEntry, PackageArchiveError> {
        let header = self
            .header(PAYLOAD_ENTRY)?
            .ok_or(PackageArchiveError::PayloadMissing)?;
        if header.method != STORED {
            return Err(PackageArchiveError::PayloadCompressed);
        }
        Ok(PayloadEntry {
            bytes: self.entry_data(&header)?,
            crc32: header.crc32,
        })
    }

    fn directory(&self) -> Result<CentralDirectory<'_>, PackageArchiveError> {
        read_central_directory(&self.end, self.end_start).map_err(PackageArchiveError::Zip)
    }

    /// The central header of the entry `name`, none when the directory does not have one. The
    /// search stops at the first header that cannot be read.
    fn header(&self, name: &str) -> Result<Option<CentralHeader<'_>>, PackageArchiveError> {
        self.directory()?
            .entries
            .iter()
            .find_map(|entry| match entry.header() {
                Ok(header) if header.name != name.as_bytes() => None,
                read => Some(read),
            })
            .transpose()
            .map_err(PackageArchiveError::Zip)
    }

    /// The data of the entry of `header`, which follows its local header.
    fn entry_data(&self, header: &CentralHeader<'_>) -> Result<SliceSource, PackageArchiveError> {
        let local_offset = u64::from(header.local_offset);
        let data_offset = match self.bytes_from(local_offset) {
            Some(local) => local_data_offset(local),
            None => local_data_offset(
                &self
                    .package
                    .read_exactly(local_offset, to_len(LOCAL_HEADER_LEN))
                    .map_err(PackageArchiveError::Read)?,
            ),
        }
        .map_err(PackageArchiveError::Zip)?;
        SliceSource::new(
            Rc::clone(&self.package),
            local_offset + to_len(data_offset),
            u64::from(header.compressed_size),
        )
        .map_err(PackageArchiveError::Read)
    }

    /// The bytes from `offset` on, when they lie in the bytes read from the end of the package.
    fn bytes_from(&self, offset: u64) -> Option<&[u8]> {
        let at = usize::try_from(offset.checked_sub(self.end_start)?).ok()?;
        self.end.get(at..)
    }
}
