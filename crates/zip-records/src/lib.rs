// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

#![forbid(unsafe_code)]

mod contents;
mod end_record;
mod read;

pub use crate::contents::{EntryContents, EntryContentsError};
pub use crate::end_record::end_record;
pub use crate::read::{
    CentralDirectory, CentralEntry, CentralHeader, DirectoryEntry, ZipReadError,
    central_directory_start, local_data_offset, read_central_directory, read_directory_entries,
    read_entries,
};

pub const LOCAL_HEADER: u32 = 0x0403_4b50;
pub const CENTRAL_HEADER: u32 = 0x0201_4b50;
pub const END_RECORD: u32 = 0x0605_4b50;
pub const DATA_DESCRIPTOR: u32 = 0x0807_4b50;
pub const ZIP64_END_RECORD: u32 = 0x0606_4b50;
pub const ZIP64_END_LOCATOR: u32 = 0x0706_4b50;
pub const ZIP64_EXTRA: u16 = 0x0001;
pub const ZIP64_MARK: u32 = u32::MAX;
pub const LOCAL_HEADER_LEN: usize = 30;
pub const CENTRAL_HEADER_LEN: usize = 46;
pub const ONLY_DISK_NUMBER: u16 = 0;
pub const DISK_COUNT: u32 = 1;
pub const EMPTY_COMMENT_LEN: u16 = 0;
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
