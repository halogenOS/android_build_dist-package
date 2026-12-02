// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

//! Reading of the ZIP64 records of sections 4.3.14, 4.3.15 and 4.5.3 of the .ZIP File Format
//! Specification 6.3.10.

use flate2::Crc;
use zip_records::{
    CENTRAL_HEADER, END_RECORD, EntryContents, LOCAL_HEADER, STORED, ZIP64_END_LOCATOR,
    ZIP64_END_RECORD, ZIP64_EXTRA, ZIP64_MARK, ZipReadError, central_directory_start,
    read_central_directory, read_entries,
};

const NAME: &[u8] = b"payload.bin";
const DATA: &[u8] = b"the bytes of the payload";
const COMMENT: &[u8] = b"signed by the signing run";
const ZIP64_VERSION: u16 = 45;
const ZIP64_END_RECORD_REST_LEN: u64 = 44;
const LOCAL_OFFSET: u64 = 0;

/// A 4-byte field of a central header that may lie in the ZIP64 extra field, in the order of that
/// field.
#[derive(Clone, Copy, PartialEq)]
enum WideField {
    Size,
    StoredSize,
    LocalOffset,
}

const ALL_WIDE_FIELDS: [WideField; 3] = [
    WideField::Size,
    WideField::StoredSize,
    WideField::LocalOffset,
];

#[derive(Clone, Copy, PartialEq)]
enum EndRecords {
    Plain,
    Zip64,
    MarkedWithoutZip64,
}

struct Layout<'a> {
    marked: &'a [WideField],
    in_extra: &'a [WideField],
    end: EndRecords,
}

struct Archive {
    bytes: Vec<u8>,
    directory_start: u64,
}

fn len_u16(bytes: &[u8]) -> [u8; 2] {
    u16::try_from(bytes.len()).unwrap().to_le_bytes()
}

fn len_u32(bytes: &[u8]) -> [u8; 4] {
    u32::try_from(bytes.len()).unwrap().to_le_bytes()
}

fn len_u64(bytes: &[u8]) -> [u8; 8] {
    u64::try_from(bytes.len()).unwrap().to_le_bytes()
}

fn crc32() -> u32 {
    let mut crc = Crc::new();
    crc.update(DATA);
    crc.sum()
}

fn write_archive(layout: &Layout<'_>) -> Archive {
    let local = write_local_record();
    let central = write_central_header(layout);
    let directory_start = u64::try_from(local.len()).unwrap();
    let end_records = write_end_records(layout.end, directory_start, &central);
    Archive {
        bytes: [local, central, end_records].concat(),
        directory_start,
    }
}

fn write_local_record() -> Vec<u8> {
    [
        &LOCAL_HEADER.to_le_bytes()[..],
        &ZIP64_VERSION.to_le_bytes(),
        &0_u16.to_le_bytes(),
        &STORED.to_le_bytes(),
        &0_u32.to_le_bytes(),
        &crc32().to_le_bytes(),
        &len_u32(DATA),
        &len_u32(DATA),
        &len_u16(NAME),
        &0_u16.to_le_bytes(),
        NAME,
        DATA,
    ]
    .concat()
}

fn write_central_header(layout: &Layout<'_>) -> Vec<u8> {
    let value_of = |field| match field {
        WideField::Size | WideField::StoredSize => len_u64(DATA),
        WideField::LocalOffset => LOCAL_OFFSET.to_le_bytes(),
    };
    let header_field = |field| {
        if layout.marked.contains(&field) {
            ZIP64_MARK.to_le_bytes()
        } else {
            u32::try_from(u64::from_le_bytes(value_of(field)))
                .unwrap()
                .to_le_bytes()
        }
    };
    let wide_values: Vec<u8> = ALL_WIDE_FIELDS
        .into_iter()
        .filter(|field| layout.in_extra.contains(field))
        .flat_map(value_of)
        .collect();
    let extra = if wide_values.is_empty() {
        Vec::new()
    } else {
        [
            &ZIP64_EXTRA.to_le_bytes()[..],
            &len_u16(&wide_values),
            &wide_values,
        ]
        .concat()
    };
    [
        &CENTRAL_HEADER.to_le_bytes()[..],
        &ZIP64_VERSION.to_le_bytes(),
        &ZIP64_VERSION.to_le_bytes(),
        &0_u16.to_le_bytes(),
        &STORED.to_le_bytes(),
        &0_u32.to_le_bytes(),
        &crc32().to_le_bytes(),
        &header_field(WideField::StoredSize),
        &header_field(WideField::Size),
        &len_u16(NAME),
        &len_u16(&extra),
        &0_u16.to_le_bytes(),
        &0_u16.to_le_bytes(),
        &0_u16.to_le_bytes(),
        &0_u32.to_le_bytes(),
        &header_field(WideField::LocalOffset),
        NAME,
        &extra,
    ]
    .concat()
}

fn write_end_records(end: EndRecords, directory_start: u64, central: &[u8]) -> Vec<u8> {
    let zip64_record_offset = directory_start + u64::try_from(central.len()).unwrap();
    let zip64_records = match end {
        EndRecords::Plain | EndRecords::MarkedWithoutZip64 => Vec::new(),
        EndRecords::Zip64 => [
            &ZIP64_END_RECORD.to_le_bytes()[..],
            &ZIP64_END_RECORD_REST_LEN.to_le_bytes(),
            &ZIP64_VERSION.to_le_bytes(),
            &ZIP64_VERSION.to_le_bytes(),
            &0_u32.to_le_bytes(),
            &0_u32.to_le_bytes(),
            &1_u64.to_le_bytes(),
            &1_u64.to_le_bytes(),
            &len_u64(central),
            &directory_start.to_le_bytes(),
            &ZIP64_END_LOCATOR.to_le_bytes(),
            &0_u32.to_le_bytes(),
            &zip64_record_offset.to_le_bytes(),
            &1_u32.to_le_bytes(),
        ]
        .concat(),
    };
    let (count, directory_len, start) = match end {
        EndRecords::Plain => (
            1_u16.to_le_bytes(),
            len_u32(central),
            u32::try_from(directory_start).unwrap().to_le_bytes(),
        ),
        EndRecords::Zip64 | EndRecords::MarkedWithoutZip64 => (
            u16::MAX.to_le_bytes(),
            ZIP64_MARK.to_le_bytes(),
            ZIP64_MARK.to_le_bytes(),
        ),
    };
    let end_record = [
        &END_RECORD.to_le_bytes()[..],
        &0_u16.to_le_bytes(),
        &0_u16.to_le_bytes(),
        &count,
        &count,
        &directory_len,
        &start,
        &len_u16(COMMENT),
        COMMENT,
    ]
    .concat();
    [zip64_records, end_record].concat()
}

fn assert_reads_the_entry(archive: &Archive) {
    let entries = read_entries(&archive.bytes).unwrap();
    let [entry] = entries.as_slice() else {
        panic!("the archive has one entry, and {} were read", entries.len());
    };
    assert_eq!(entry.name, NAME);
    assert_eq!(entry.compressed_size, u64::try_from(DATA.len()).unwrap());
    assert_eq!(entry.uncompressed_size, u64::try_from(DATA.len()).unwrap());
    assert!(matches!(
        entry.contents().unwrap(),
        EntryContents::Stored(DATA)
    ));
}

#[test]
fn an_archive_without_zip64_records_is_read() {
    assert_reads_the_entry(&write_archive(&Layout {
        marked: &[],
        in_extra: &[],
        end: EndRecords::Plain,
    }));
}

#[test]
fn an_archive_with_every_value_in_zip64_records_is_read() {
    assert_reads_the_entry(&write_archive(&Layout {
        marked: &ALL_WIDE_FIELDS,
        in_extra: &ALL_WIDE_FIELDS,
        end: EndRecords::Zip64,
    }));
}

#[test]
fn a_header_reads_from_its_zip64_extra_field_only_the_values_it_marks() {
    assert_reads_the_entry(&write_archive(&Layout {
        marked: &[WideField::LocalOffset],
        in_extra: &[WideField::LocalOffset],
        end: EndRecords::Plain,
    }));
}

#[test]
fn the_directory_start_comes_from_the_zip64_end_record_in_the_tail_of_an_archive() {
    let archive = write_archive(&Layout {
        marked: &ALL_WIDE_FIELDS,
        in_extra: &ALL_WIDE_FIELDS,
        end: EndRecords::Zip64,
    });
    let tail_start = archive.directory_start;
    let tail = &archive.bytes[usize::try_from(tail_start).unwrap()..];

    assert_eq!(
        central_directory_start(tail, tail_start),
        Ok(archive.directory_start)
    );
    let directory = read_central_directory(tail, tail_start).unwrap();
    assert_eq!(directory.comment, COMMENT);
    let [entry] = directory.entries.as_slice() else {
        panic!("the directory has one entry");
    };
    assert_eq!(entry.local_offset, LOCAL_OFFSET);
}

#[test]
fn an_end_record_marking_zip64_values_without_a_zip64_end_record_is_refused() {
    let archive = write_archive(&Layout {
        marked: &[],
        in_extra: &[],
        end: EndRecords::MarkedWithoutZip64,
    });

    assert!(matches!(
        read_entries(&archive.bytes),
        Err(ZipReadError::NoZip64EndRecord)
    ));
}

#[test]
fn a_header_marking_a_value_that_its_zip64_extra_field_lacks_is_refused() {
    let archive = write_archive(&Layout {
        marked: &ALL_WIDE_FIELDS,
        in_extra: &[WideField::Size, WideField::StoredSize],
        end: EndRecords::Zip64,
    });

    assert!(matches!(
        read_entries(&archive.bytes),
        Err(ZipReadError::NoZip64Value)
    ));
}
