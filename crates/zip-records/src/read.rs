// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::fmt;

use crate::zip64::{Zip64EndRecord, read_zip64_end_record, zip64_extra_values};
use crate::{
    CENTRAL_HEADER, CENTRAL_HEADER_LEN, END_RECORD, END_RECORD_LEN, LOCAL_HEADER, LOCAL_HEADER_LEN,
    LONGEST_END_RECORD_LEN, ZIP64_MARK,
};

const CENTRAL_LENGTHS_AT: usize = 28;

/// An entry of a zip archive: the fields of its central header and its data.
pub struct CentralEntry<'a> {
    /// The version of the specification and the system of the tool that wrote the entry ("version
    /// made by").
    pub creator_version: u16,
    /// The version of the specification needed by a reader to read the entry ("version needed to
    /// extract").
    pub reader_version: u16,
    /// The general purpose bit flags of the entry.
    pub flags: u16,
    /// The compression method of the data, such as [`STORED`](crate::STORED) or
    /// [`DEFLATED`](crate::DEFLATED).
    pub method: u16,
    /// The time of the last change of the file, in the MS-DOS form.
    pub modified_time: u16,
    /// The date of the last change of the file, in the MS-DOS form.
    pub modified_date: u16,
    /// The CRC-32 of the file.
    pub crc32: u32,
    /// The number of bytes of the data as stored.
    pub compressed_size: u64,
    /// The number of bytes of the file.
    pub uncompressed_size: u64,
    /// The bytes of the name of the file.
    pub name: &'a [u8],
    /// The length of the name declared by the header.
    pub name_len: u16,
    /// The bytes of the extra field.
    pub extra: &'a [u8],
    /// The bytes of the comment of the entry.
    pub comment: &'a [u8],
    /// The length of the comment declared by the header.
    pub comment_len: u16,
    /// The external attributes of the file, which contain its Unix mode in their upper 16 bits when
    /// a Unix tool wrote it.
    pub external_attributes: u32,
    /// The data of the entry as it is stored, compressed or not.
    pub data: &'a [u8],
}

/// The fields of the header of an entry of a central directory, which tell how the data of the
/// entry is stored and where its local header lies.
pub struct CentralHeader<'a> {
    /// The version of the specification and the system of the tool that wrote the entry ("version
    /// made by").
    pub creator_version: u16,
    /// The version of the specification needed by a reader to read the entry ("version needed to
    /// extract").
    pub reader_version: u16,
    /// The general purpose bit flags of the entry.
    pub flags: u16,
    /// The compression method of the data, such as [`STORED`](crate::STORED) or
    /// [`DEFLATED`](crate::DEFLATED).
    pub method: u16,
    /// The time of the last change of the file, in the MS-DOS form.
    pub modified_time: u16,
    /// The date of the last change of the file, in the MS-DOS form.
    pub modified_date: u16,
    /// The CRC-32 of the file.
    pub crc32: u32,
    /// The number of bytes of the data as stored.
    pub compressed_size: u64,
    /// The number of bytes of the file.
    pub uncompressed_size: u64,
    /// The bytes of the name of the file.
    pub name: &'a [u8],
    /// The length of the name declared by the header.
    pub name_len: u16,
    /// The bytes of the extra field.
    pub extra: &'a [u8],
    /// The bytes of the comment of the entry.
    pub comment: &'a [u8],
    /// The length of the comment declared by the header.
    pub comment_len: u16,
    /// The external attributes of the file, which contain its Unix mode in their upper 16 bits when
    /// a Unix tool wrote it.
    pub external_attributes: u32,
    /// The offset of the local header of the entry from the start of the archive.
    pub local_offset: u64,
}

impl<'a> CentralHeader<'a> {
    /// The entry of this header with `data`, the data of the entry that follows its local header.
    #[must_use]
    pub fn entry(&self, data: &'a [u8]) -> CentralEntry<'a> {
        CentralEntry {
            creator_version: self.creator_version,
            reader_version: self.reader_version,
            flags: self.flags,
            method: self.method,
            modified_time: self.modified_time,
            modified_date: self.modified_date,
            crc32: self.crc32,
            compressed_size: self.compressed_size,
            uncompressed_size: self.uncompressed_size,
            name: self.name,
            name_len: self.name_len,
            extra: self.extra,
            comment: self.comment,
            comment_len: self.comment_len,
            external_attributes: self.external_attributes,
            data,
        }
    }
}

impl CentralEntry<'_> {
    /// The name of the file, with bytes that are not UTF-8 replaced.
    #[must_use]
    pub fn display_name(&self) -> String {
        String::from_utf8_lossy(self.name).into_owned()
    }
}

/// Why the records of a zip archive cannot be read.
#[derive(Debug, Eq, PartialEq)]
pub enum ZipReadError {
    /// The archive does not have an end record of a central directory.
    NoEndRecord,
    /// A header or the data of an entry lies past the end of the archive.
    Truncated,
    /// The end record marks a value as lying in the ZIP64 end record, and no ZIP64 end record
    /// and locator precede it.
    NoZip64EndRecord,
    /// A central header marks a value as lying in its ZIP64 extra field, and the field does not
    /// contain it.
    NoZip64Value,
}

impl fmt::Display for ZipReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoEndRecord => {
                f.write_str("the archive has no end record of a central directory")
            }
            Self::Truncated => {
                f.write_str("a header or the data of an entry lies past the end of the archive")
            }
            Self::NoZip64EndRecord => f.write_str(
                "the end record of the central directory refers to a ZIP64 end record, which the \
                 archive does not have",
            ),
            Self::NoZip64Value => f.write_str(
                "a central header refers to a value in its ZIP64 extra field, which the field \
                 does not contain",
            ),
        }
    }
}

impl std::error::Error for ZipReadError {}

/// An entry of a central directory, with the bytes of its name, extra field and comment.
pub struct DirectoryEntry<'a> {
    /// The bytes of the central header of the entry, with its name, extra field and comment.
    pub bytes: &'a [u8],
    /// The offset of the local header of the entry from the start of the archive.
    pub local_offset: u64,
}

impl<'a> DirectoryEntry<'a> {
    /// The fields of the header of the entry.
    ///
    /// # Errors
    ///
    /// Fails when the entry does not start with the signature of a central header, is too short for
    /// its fields, or marks a value that its ZIP64 extra field does not contain.
    pub fn header(&self) -> Result<CentralHeader<'a>, ZipReadError> {
        read_central_header(&mut Fields { rest: self.bytes })
    }
}

/// The central directory of a zip archive and the comment of its end record.
pub struct CentralDirectory<'a> {
    /// The bytes of the tail that come before the central directory.
    pub bytes_before: &'a [u8],
    /// The entries of the directory, in its order.
    pub entries: Vec<DirectoryEntry<'a>>,
    /// The comment of the end record.
    pub comment: &'a [u8],
}

/// The entries of the central directory of the zip archive `jar`.
///
/// # Errors
///
/// Fails when `jar` does not have an end record of a central directory, or is too short for the
/// records that it declares.
pub fn read_entries(jar: &[u8]) -> Result<Vec<CentralEntry<'_>>, ZipReadError> {
    read_central_directory(jar, 0)?
        .entries
        .iter()
        .map(|entry| read_central_entry(jar, entry))
        .collect()
}

/// Reads the central directory of a zip whose bytes from `tail_start` to its end are `tail`.
///
/// # Errors
///
/// Fails when `tail` does not have an end record of a central directory, when the directory or its
/// ZIP64 end record starts before `tail_start`, or when `tail` is too short for the records that it
/// declares.
pub fn read_central_directory(
    tail: &[u8],
    tail_start: u64,
) -> Result<CentralDirectory<'_>, ZipReadError> {
    let EndRecord {
        count,
        start,
        comment,
    } = read_end_record(tail, tail_start)?;
    let start_in_tail = start
        .checked_sub(tail_start)
        .and_then(|at| usize::try_from(at).ok())
        .ok_or(ZipReadError::Truncated)?;
    let (bytes_before, rest) = tail
        .split_at_checked(start_in_tail)
        .ok_or(ZipReadError::Truncated)?;
    let mut central = Fields { rest };
    let entries = (0..count)
        .map(|_| read_directory_entry(&mut central))
        .collect::<Result<_, _>>()?;
    Ok(CentralDirectory {
        bytes_before,
        entries,
        comment,
    })
}

/// The offset in the archive of the central directory of a zip whose bytes from `tail_start` to its
/// end are `tail`, which contains its end records.
///
/// # Errors
///
/// Fails when `tail` does not have an end record of a central directory, or when the end record
/// refers to a ZIP64 end record that `tail` does not contain.
pub fn central_directory_start(tail: &[u8], tail_start: u64) -> Result<u64, ZipReadError> {
    Ok(read_end_record(tail, tail_start)?.start)
}

/// The offset of the data of an entry from the start of its local header, read from `local`, the
/// local header from its start on.
///
/// # Errors
///
/// Fails when `local` does not start with the signature of a local header or is shorter than its
/// fixed fields.
pub fn local_data_offset(local: &[u8]) -> Result<usize, ZipReadError> {
    let mut fields = Fields { rest: local };
    if fields.u32()? != LOCAL_HEADER {
        return Err(ZipReadError::Truncated);
    }
    let mut lengths = Fields::at(local, LOCAL_HEADER_LEN - 4)?;
    let name_len = usize::from(lengths.u16()?);
    let extra_len = usize::from(lengths.u16()?);
    Ok(LOCAL_HEADER_LEN + name_len + extra_len)
}

struct EndRecord<'a> {
    count: usize,
    start: u64,
    comment: &'a [u8],
}

fn read_end_record(tail: &[u8], tail_start: u64) -> Result<EndRecord<'_>, ZipReadError> {
    let end = find_end_record(tail)?;
    let mut end_fields = Fields::at(tail, end + 10)?;
    let count = end_fields.u16()?;
    let _central_size = end_fields.u32()?;
    let start = end_fields.u32()?;
    let comment_len = usize::from(end_fields.u16()?);
    let comment = end_fields.take(comment_len)?;
    let Zip64EndRecord { count, start } = if count == u16::MAX || start == ZIP64_MARK {
        read_zip64_end_record(tail, tail_start, end)?
    } else {
        Zip64EndRecord {
            count: u64::from(count),
            start: u64::from(start),
        }
    };
    Ok(EndRecord {
        count: usize::try_from(count).map_err(|_| ZipReadError::Truncated)?,
        start,
        comment,
    })
}

/// Reads entries of a central directory that follow each other up to the end of `entries`.
///
/// # Errors
///
/// Fails when an entry ends past the end of `entries`.
pub fn read_directory_entries(entries: &[u8]) -> Result<Vec<DirectoryEntry<'_>>, ZipReadError> {
    let mut fields = Fields { rest: entries };
    std::iter::from_fn(|| (!fields.rest.is_empty()).then(|| read_directory_entry(&mut fields)))
        .collect()
}

fn read_directory_entry<'a>(fields: &mut Fields<'a>) -> Result<DirectoryEntry<'a>, ZipReadError> {
    let entry = fields.rest;
    let mut lengths = Fields::at(entry, CENTRAL_LENGTHS_AT)?;
    let variable_len =
        usize::from(lengths.u16()?) + usize::from(lengths.u16()?) + usize::from(lengths.u16()?);
    let bytes = fields.take(CENTRAL_HEADER_LEN + variable_len)?;
    let local_offset = read_central_header(&mut Fields { rest: bytes })?.local_offset;
    Ok(DirectoryEntry {
        bytes,
        local_offset,
    })
}

fn find_end_record(jar: &[u8]) -> Result<usize, ZipReadError> {
    let earliest = jar.len().saturating_sub(LONGEST_END_RECORD_LEN);
    let latest = jar
        .len()
        .checked_sub(END_RECORD_LEN)
        .ok_or(ZipReadError::NoEndRecord)?;
    (earliest..=latest)
        .rev()
        .find(|&at| jar[at..at + 4] == END_RECORD.to_le_bytes())
        .ok_or(ZipReadError::NoEndRecord)
}

fn read_central_entry<'a>(
    jar: &'a [u8],
    entry: &DirectoryEntry<'a>,
) -> Result<CentralEntry<'a>, ZipReadError> {
    let header = entry.header()?;
    let local_offset = fit_usize(header.local_offset)?;
    let data_start = local_offset + local_data_offset(Fields::at(jar, local_offset)?.rest)?;
    let data = Fields::at(jar, data_start)?.take(fit_usize(header.compressed_size)?)?;
    Ok(header.entry(data))
}

fn read_central_header<'a>(fields: &mut Fields<'a>) -> Result<CentralHeader<'a>, ZipReadError> {
    if fields.u32()? != CENTRAL_HEADER {
        return Err(ZipReadError::Truncated);
    }
    let creator_version = fields.u16()?;
    let reader_version = fields.u16()?;
    let flags = fields.u16()?;
    let method = fields.u16()?;
    let modified_time = fields.u16()?;
    let modified_date = fields.u16()?;
    let crc32 = fields.u32()?;
    let compressed_size = fields.u32()?;
    let uncompressed_size = fields.u32()?;
    let name_len = fields.u16()?;
    let extra_len = usize::from(fields.u16()?);
    let comment_len = fields.u16()?;
    let _disk_and_internal_attributes = fields.take(4)?;
    let external_attributes = fields.u32()?;
    let local_offset = fields.u32()?;
    let name = fields.take(usize::from(name_len))?;
    let extra = fields.take(extra_len)?;
    let comment = fields.take(usize::from(comment_len))?;
    let mut zip64_values = Fields {
        rest: zip64_extra_values(extra),
    };
    let mut widen = |value: u32| match value {
        ZIP64_MARK => zip64_values.u64().map_err(|_| ZipReadError::NoZip64Value),
        value => Ok(u64::from(value)),
    };
    let uncompressed_size = widen(uncompressed_size)?;
    let compressed_size = widen(compressed_size)?;
    let local_offset = widen(local_offset)?;
    Ok(CentralHeader {
        creator_version,
        reader_version,
        flags,
        method,
        modified_time,
        modified_date,
        crc32,
        compressed_size,
        uncompressed_size,
        name,
        name_len,
        extra,
        comment,
        comment_len,
        external_attributes,
        local_offset,
    })
}

fn fit_usize(value: u64) -> Result<usize, ZipReadError> {
    usize::try_from(value).map_err(|_| ZipReadError::Truncated)
}

pub(crate) struct Fields<'a> {
    pub rest: &'a [u8],
}

impl<'a> Fields<'a> {
    pub(crate) fn at(jar: &'a [u8], offset: usize) -> Result<Self, ZipReadError> {
        jar.get(offset..)
            .map(|rest| Self { rest })
            .ok_or(ZipReadError::Truncated)
    }

    pub(crate) fn take(&mut self, len: usize) -> Result<&'a [u8], ZipReadError> {
        if len > self.rest.len() {
            return Err(ZipReadError::Truncated);
        }
        let (taken, rest) = self.rest.split_at(len);
        self.rest = rest;
        Ok(taken)
    }

    pub(crate) fn u16(&mut self) -> Result<u16, ZipReadError> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    pub(crate) fn u32(&mut self) -> Result<u32, ZipReadError> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, ZipReadError> {
        let mut bytes = [0; 8];
        bytes.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(bytes))
    }
}
