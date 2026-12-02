// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use zip_records::{
    END_RECORD, ZIP64_END_RECORD, ZIP64_MARK, central_directory_start, read_central_directory,
};

use super::{
    Entry, MADE_ON_UNIX, Method, VERSION_DEFLATED, VERSION_STORED, VERSION_ZIP64, central_directory,
};

const PAST_ZIP64_MARK: u64 = 0x1_2000_0000;
const VERSION_NEEDED_AT: usize = 4;
const CENTRAL_MADE_BY_AT: usize = 4;
const CENTRAL_VERSION_NEEDED_AT: usize = 6;
const ZIP64_END_RECORD_MADE_BY_AT: usize = 12;
const END_RECORD_LEN_BEFORE_COMMENT_LEN: usize = 20;
const EMPTY_COMMENT_LEN: [u8; 2] = [0, 0];
const END_RECORD_DIRECTORY_LEN_AT: usize = 12;

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn stored_entry(size: u64, offset: u64) -> Entry {
    Entry {
        name: "pkmd.bin",
        crc: 0x29a4_f5bf,
        size,
        offset,
        method: Method::Stored,
    }
}

fn deflated_entry(offset: u64) -> Entry {
    Entry {
        name: "META-INF/com/android/otacert",
        crc: 0x5ee0_fd07,
        size: 2179,
        offset,
        method: Method::Deflated {
            compressed_len: 1579,
        },
    }
}

#[test]
fn the_local_header_of_an_entry_past_the_zip64_mark_names_the_version_of_its_method() {
    let stored = stored_entry(1032, PAST_ZIP64_MARK);
    let deflated = deflated_entry(PAST_ZIP64_MARK);

    assert_eq!(
        u16_at(&stored.local_header(), VERSION_NEEDED_AT),
        VERSION_STORED
    );
    assert_eq!(
        u16_at(&deflated.local_header(), VERSION_NEEDED_AT),
        VERSION_DEFLATED
    );
}

#[test]
fn the_local_header_of_a_stored_entry_with_zip64_sizes_names_the_zip64_version() {
    let entry = stored_entry(PAST_ZIP64_MARK, 0);

    assert_eq!(
        u16_at(&entry.local_header(), VERSION_NEEDED_AT),
        VERSION_ZIP64
    );
}

#[test]
fn the_central_header_of_an_entry_past_the_zip64_mark_names_the_zip64_version() {
    let header = stored_entry(1032, PAST_ZIP64_MARK).central_header();

    assert_eq!(
        u16_at(&header, CENTRAL_MADE_BY_AT),
        MADE_ON_UNIX | VERSION_ZIP64
    );
    assert_eq!(u16_at(&header, CENTRAL_VERSION_NEEDED_AT), VERSION_ZIP64);
}

#[test]
fn a_directory_past_the_zip64_mark_marks_only_its_offset_in_the_end_record() {
    let entries = [stored_entry(1032, PAST_ZIP64_MARK)];
    let directory_len = entries[0].central_header().len();

    let records = central_directory(&entries, PAST_ZIP64_MARK + 1032);

    let zip64_record = &records[directory_len..];
    assert_eq!(u32_at(zip64_record, 0), ZIP64_END_RECORD);
    assert_eq!(
        u16_at(zip64_record, ZIP64_END_RECORD_MADE_BY_AT),
        VERSION_ZIP64
    );
    let end_record = &records[records.len() - END_RECORD_LEN_BEFORE_COMMENT_LEN..];
    assert_eq!(u32_at(end_record, 0), END_RECORD);
    assert_eq!(
        u32_at(end_record, END_RECORD_DIRECTORY_LEN_AT),
        u32::try_from(directory_len).unwrap()
    );
    assert_eq!(
        u32_at(end_record, END_RECORD_DIRECTORY_LEN_AT + 4),
        ZIP64_MARK
    );
}

#[test]
fn a_zip_reader_finds_the_directory_written_past_the_zip64_mark() {
    let entries = [stored_entry(1032, PAST_ZIP64_MARK)];
    let directory_start = PAST_ZIP64_MARK + 1032;

    let records = [
        central_directory(&entries, directory_start),
        EMPTY_COMMENT_LEN.to_vec(),
    ]
    .concat();

    assert_eq!(
        central_directory_start(&records, directory_start),
        Ok(directory_start)
    );
    let directory = read_central_directory(&records, directory_start).unwrap();
    let [entry] = directory.entries.as_slice() else {
        panic!("the directory has one entry");
    };
    assert_eq!(entry.local_offset, PAST_ZIP64_MARK);
}
