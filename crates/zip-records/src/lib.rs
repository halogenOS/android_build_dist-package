// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

//! The records of a zip archive, read and written byte for byte as the .ZIP File Format
//! Specification 6.3.10 defines them. ZIP64 records are read, and not written. The sections named in this crate are those of
//! <https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT>, checked 2026-11-28.

#![forbid(unsafe_code)]

mod contents;
mod end_record;
mod read;
mod zip64;

pub use crate::contents::{EntryContents, EntryContentsError};
pub use crate::end_record::end_record;
use crate::zip64::{ZIP64_END_LOCATOR_LEN, ZIP64_END_RECORD_LEN};

pub use crate::read::{
    CentralDirectory, CentralEntry, CentralHeader, DirectoryEntry, ZipReadError,
    central_directory_start, local_data_offset, read_central_directory, read_directory_entries,
    read_entries,
};

/// The signature of a local file header (section 4.3.7).
pub const LOCAL_HEADER: u32 = 0x0403_4b50;
/// The signature of a central directory file header (section 4.3.12).
pub const CENTRAL_HEADER: u32 = 0x0201_4b50;
/// The signature of an end of central directory record (section 4.3.16).
pub const END_RECORD: u32 = 0x0605_4b50;
/// The signature of a data descriptor (section 4.3.9).
pub const DATA_DESCRIPTOR: u32 = 0x0807_4b50;
/// The signature of a ZIP64 end of central directory record (section 4.3.14).
pub const ZIP64_END_RECORD: u32 = 0x0606_4b50;
/// The signature of a ZIP64 end of central directory locator (section 4.3.15).
pub const ZIP64_END_LOCATOR: u32 = 0x0706_4b50;
/// The id of the ZIP64 extended information extra field (section 4.5.3).
pub const ZIP64_EXTRA: u16 = 0x0001;
/// The value of a 4-byte field whose real value lies in ZIP64 records (section 4.4.1.4).
pub const ZIP64_MARK: u32 = u32::MAX;
/// The number of bytes of the fixed fields of a local file header, before its name.
pub const LOCAL_HEADER_LEN: usize = 30;
/// The number of bytes of the fixed fields of a central directory file header, before its name.
pub const CENTRAL_HEADER_LEN: usize = 46;
/// The number of the disk of an archive on one disk.
pub const ONLY_DISK_NUMBER: u16 = 0;
/// The number of disks of an archive on one disk.
pub const DISK_COUNT: u32 = 1;
/// The comment length of a record without a comment.
pub const EMPTY_COMMENT_LEN: u16 = 0;
/// The internal attributes of an entry that does not declare any.
pub const NO_INTERNAL_ATTRIBUTES: u16 = 0;
/// The compression method of an entry whose data is stored as it is.
pub const STORED: u16 = 0;
/// The compression method of an entry whose data is deflated (section 4.4.5 of the .ZIP File Format
/// Specification 6.3.10, <https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT>, checked
/// 2026-11-28).
pub const DEFLATED: u16 = 8;

/// The fixed fields of an end of central directory record, before its comment.
const END_RECORD_LEN: usize = 22;
/// The longest comment of an end of central directory record, whose length is a 2-byte field.
const MAX_COMMENT_LEN: usize = 0xffff;
/// The longest end of central directory record: its fixed fields and the longest comment
/// (sections 4.3.16 and 4.4.25 of the .ZIP File Format Specification 6.3.10,
/// <https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT>, checked 2026-11-19).
pub const LONGEST_END_RECORD_LEN: usize = END_RECORD_LEN + MAX_COMMENT_LEN;
/// The longest stretch at the end of an archive that holds its end records: a ZIP64 end record
/// without extensible data, its locator and the longest end record.
pub const LONGEST_END_RECORDS_LEN: usize =
    ZIP64_END_RECORD_LEN + ZIP64_END_LOCATOR_LEN + LONGEST_END_RECORD_LEN;
