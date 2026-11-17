// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::{CENTRAL_HEADER, END_RECORD, LOCAL_HEADER, LOCAL_HEADER_LEN, ZIP64_MARK};

const END_RECORD_LEN: usize = 22;
const MAX_COMMENT_LEN: usize = 0xffff;

pub struct CentralEntry<'a> {
    pub creator_version: u16,
    pub reader_version: u16,
    pub flags: u16,
    pub method: u16,
    pub modified_time: u16,
    pub modified_date: u16,
    pub crc32: u32,
    pub compressed_size: u32,
    pub uncompressed_size: u32,
    pub name: &'a [u8],
    pub name_len: u16,
    pub extra: &'a [u8],
    pub comment: &'a [u8],
    pub comment_len: u16,
    pub external_attributes: u32,
    pub data: &'a [u8],
}

impl CentralEntry<'_> {
    #[must_use]
    pub fn display_name(&self) -> String {
        String::from_utf8_lossy(self.name).into_owned()
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum ZipReadError {
    NoEndRecord,
    Truncated,
    Zip64,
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
            Self::Zip64 => f.write_str("the archive has ZIP64 records"),
        }
    }
}

impl core::error::Error for ZipReadError {}

pub fn read_entries(jar: &[u8]) -> Result<Vec<CentralEntry<'_>>, ZipReadError> {
    let end = find_end_record(jar)?;
    let mut end_fields = Fields::at(jar, end + 10)?;
    let count = usize::from(end_fields.u16()?);
    let _central_size = end_fields.u32()?;
    let central_start = end_fields.u32()?;
    if central_start == ZIP64_MARK || count == usize::from(u16::MAX) {
        return Err(ZipReadError::Zip64);
    }
    let mut central = Fields::at(jar, to_usize(central_start))?;
    (0..count)
        .map(|_| read_central_header(jar, &mut central))
        .collect()
}

fn find_end_record(jar: &[u8]) -> Result<usize, ZipReadError> {
    let earliest = jar.len().saturating_sub(END_RECORD_LEN + MAX_COMMENT_LEN);
    let latest = jar
        .len()
        .checked_sub(END_RECORD_LEN)
        .ok_or(ZipReadError::NoEndRecord)?;
    (earliest..=latest)
        .rev()
        .find(|&at| jar[at..at + 4] == END_RECORD.to_le_bytes())
        .ok_or(ZipReadError::NoEndRecord)
}

fn read_central_header<'a>(
    jar: &'a [u8],
    fields: &mut Fields<'a>,
) -> Result<CentralEntry<'a>, ZipReadError> {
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
    if [compressed_size, uncompressed_size, local_offset].contains(&ZIP64_MARK) {
        return Err(ZipReadError::Zip64);
    }
    let data = local_data(jar, to_usize(local_offset), to_usize(compressed_size))?;
    Ok(CentralEntry {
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
        data,
    })
}

fn local_data(
    jar: &[u8],
    local_offset: usize,
    compressed_size: usize,
) -> Result<&[u8], ZipReadError> {
    let mut local = Fields::at(jar, local_offset)?;
    if local.u32()? != LOCAL_HEADER {
        return Err(ZipReadError::Truncated);
    }
    let mut lengths = Fields::at(jar, local_offset + LOCAL_HEADER_LEN - 4)?;
    let name_len = usize::from(lengths.u16()?);
    let extra_len = usize::from(lengths.u16()?);
    let mut data = Fields::at(jar, local_offset + LOCAL_HEADER_LEN + name_len + extra_len)?;
    data.take(compressed_size)
}

fn to_usize(value: u32) -> usize {
    usize::try_from(value).expect("a 32-bit field fits the address space of the targets")
}

struct Fields<'a> {
    rest: &'a [u8],
}

impl<'a> Fields<'a> {
    fn at(jar: &'a [u8], offset: usize) -> Result<Self, ZipReadError> {
        jar.get(offset..)
            .map(|rest| Self { rest })
            .ok_or(ZipReadError::Truncated)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], ZipReadError> {
        if len > self.rest.len() {
            return Err(ZipReadError::Truncated);
        }
        let (taken, rest) = self.rest.split_at(len);
        self.rest = rest;
        Ok(taken)
    }

    fn u16(&mut self) -> Result<u16, ZipReadError> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, ZipReadError> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }
}
