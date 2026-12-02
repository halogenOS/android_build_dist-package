// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use byte_io::to_len;
pub(crate) use zip_records::END_RECORD;
use zip_records::{
    CENTRAL_HEADER, DATA_DESCRIPTOR, DISK_COUNT, EMPTY_COMMENT_LEN, LOCAL_HEADER,
    NO_INTERNAL_ATTRIBUTES, ONLY_DISK_NUMBER, ZIP64_END_LOCATOR, ZIP64_END_RECORD, ZIP64_EXTRA,
    ZIP64_MARK,
};

const VERSION_STORED: u16 = 10;
const VERSION_DEFLATED: u16 = 20;
const VERSION_ZIP64: u16 = 45;
const MADE_ON_UNIX: u16 = 0x0300;
const METHOD_STORED: u16 = 0;
const METHOD_DEFLATED: u16 = 8;
const UTF8_FLAG: u16 = 0x800;
const DATA_DESCRIPTOR_FLAG: u16 = 0x8;
const DOS_DATE: u16 = ((2009 - 1980) << 9) | (1 << 5) | 1;
const DOS_TIME: u16 = 0;
const STORED_EXTERNAL_ATTRIBUTES: u32 = 0o100_644 << 16;
const JAR_MAGIC: [u8; 4] = [0xfe, 0xca, 0, 0];
const ALIGNMENT_EXTRA: [u8; 6] = [0x35, 0xd9, 2, 0, 0, 0];
const ZIP64_END_RECORD_REST: u64 = 44;

// signapk writes the signed package with java.util.zip.ZipOutputStream, whose writeLOC, writeCEN and
// writeEND decide which fields take ZIP64 records and which version they name, in
// https://github.com/openjdk/jdk21u/blob/master/src/java.base/share/classes/java/util/zip/ZipOutputStream.java
// checked 2026-12-02 against src.zip of prebuilts/jdk/jdk21.

#[derive(Clone, Copy)]
pub(crate) enum Method {
    Stored,
    Deflated { compressed_len: u64 },
}

pub(crate) struct Entry {
    pub name: &'static str,
    pub crc: u32,
    pub size: u64,
    pub offset: u64,
    pub method: Method,
}

impl Entry {
    fn stored_len(&self) -> u64 {
        match self.method {
            Method::Stored => self.size,
            Method::Deflated { compressed_len } => compressed_len,
        }
    }

    fn sizes_need_zip64(&self) -> bool {
        needs_zip64(self.size) || needs_zip64(self.stored_len())
    }

    fn method_version(&self) -> u16 {
        match self.method {
            Method::Stored => VERSION_STORED,
            Method::Deflated { .. } => VERSION_DEFLATED,
        }
    }

    fn local_version_needed(&self) -> u16 {
        match self.method {
            Method::Stored if self.sizes_need_zip64() => VERSION_ZIP64,
            _ => self.method_version(),
        }
    }

    fn central_version_needed(&self) -> u16 {
        if self.sizes_need_zip64() || needs_zip64(self.offset) {
            VERSION_ZIP64
        } else {
            self.method_version()
        }
    }

    fn flags(&self) -> u16 {
        match self.method {
            Method::Stored => UTF8_FLAG,
            Method::Deflated { .. } => UTF8_FLAG | DATA_DESCRIPTOR_FLAG,
        }
    }

    fn compression(&self) -> u16 {
        match self.method {
            Method::Stored => METHOD_STORED,
            Method::Deflated { .. } => METHOD_DEFLATED,
        }
    }

    fn signapk_extra(&self) -> Vec<u8> {
        let jar_magic: &[u8] = if self.offset == 0 { &JAR_MAGIC } else { &[] };
        let alignment: &[u8] = match self.method {
            Method::Stored => &ALIGNMENT_EXTRA,
            Method::Deflated { .. } => &[],
        };
        [jar_magic, alignment].concat()
    }

    pub(crate) fn local_header(&self) -> Vec<u8> {
        let (crc, sizes, zip64) = match self.method {
            Method::Deflated { .. } => (0, [0, 0], Vec::new()),
            Method::Stored if self.sizes_need_zip64() => (
                self.crc,
                [ZIP64_MARK, ZIP64_MARK],
                zip64_extra(&[self.size, self.stored_len()]),
            ),
            Method::Stored => (
                self.crc,
                [narrow(self.stored_len()), narrow(self.size)],
                Vec::new(),
            ),
        };
        let extra = [zip64, self.signapk_extra()].concat();
        [
            &LOCAL_HEADER.to_le_bytes()[..],
            &self.local_version_needed().to_le_bytes(),
            &self.common_fields(),
            &crc.to_le_bytes(),
            &sizes[0].to_le_bytes(),
            &sizes[1].to_le_bytes(),
            &name_len(self.name).to_le_bytes(),
            &extra_len(&extra).to_le_bytes(),
            self.name.as_bytes(),
            &extra,
        ]
        .concat()
    }

    pub(crate) fn data_descriptor(&self) -> Vec<u8> {
        let sizes: Vec<u8> = match self.method {
            Method::Stored => return Vec::new(),
            Method::Deflated { compressed_len } if self.sizes_need_zip64() => {
                [compressed_len.to_le_bytes(), self.size.to_le_bytes()].concat()
            }
            Method::Deflated { compressed_len } => [
                narrow(compressed_len).to_le_bytes(),
                narrow(self.size).to_le_bytes(),
            ]
            .concat(),
        };
        [
            &DATA_DESCRIPTOR.to_le_bytes()[..],
            &self.crc.to_le_bytes(),
            &sizes,
        ]
        .concat()
    }

    pub(crate) fn len_in_file(&self) -> u64 {
        to_len(self.local_header().len() + self.data_descriptor().len()) + self.stored_len()
    }

    fn central_header(&self) -> Vec<u8> {
        let (stored_len, size, offset) = (
            narrow_or_mark(self.stored_len()),
            narrow_or_mark(self.size),
            narrow_or_mark(self.offset),
        );
        let wide: Vec<u64> = [
            (size == ZIP64_MARK).then_some(self.size),
            (stored_len == ZIP64_MARK).then_some(self.stored_len()),
            (offset == ZIP64_MARK).then_some(self.offset),
        ]
        .into_iter()
        .flatten()
        .collect();
        let zip64 = if wide.is_empty() {
            Vec::new()
        } else {
            zip64_extra(&wide)
        };
        let extra = [zip64, self.signapk_extra()].concat();
        let version_needed = self.central_version_needed();
        let (made_by, external_attributes) = match self.method {
            Method::Stored => (MADE_ON_UNIX | version_needed, STORED_EXTERNAL_ATTRIBUTES),
            Method::Deflated { .. } => (version_needed, 0),
        };
        [
            &CENTRAL_HEADER.to_le_bytes()[..],
            &made_by.to_le_bytes(),
            &version_needed.to_le_bytes(),
            &self.common_fields(),
            &self.crc.to_le_bytes(),
            &stored_len.to_le_bytes(),
            &size.to_le_bytes(),
            &name_len(self.name).to_le_bytes(),
            &extra_len(&extra).to_le_bytes(),
            &EMPTY_COMMENT_LEN.to_le_bytes(),
            &ONLY_DISK_NUMBER.to_le_bytes(),
            &NO_INTERNAL_ATTRIBUTES.to_le_bytes(),
            &external_attributes.to_le_bytes(),
            &offset.to_le_bytes(),
            self.name.as_bytes(),
            &extra,
        ]
        .concat()
    }

    fn common_fields(&self) -> Vec<u8> {
        [
            self.flags().to_le_bytes(),
            self.compression().to_le_bytes(),
            DOS_TIME.to_le_bytes(),
            DOS_DATE.to_le_bytes(),
        ]
        .concat()
    }
}

pub(crate) fn central_directory(entries: &[Entry], offset: u64) -> Vec<u8> {
    let directory: Vec<u8> = entries.iter().flat_map(Entry::central_header).collect();
    let directory_len = to_len(directory.len());
    let count = u16::try_from(entries.len()).expect("a package has fewer than 65,536 entries");
    let is_zip64 = needs_zip64(offset) || needs_zip64(directory_len);
    let zip64_records = if is_zip64 {
        let record_offset = offset + directory_len;
        let entries = u64::from(count);
        [
            &ZIP64_END_RECORD.to_le_bytes()[..],
            &ZIP64_END_RECORD_REST.to_le_bytes(),
            &VERSION_ZIP64.to_le_bytes(),
            &VERSION_ZIP64.to_le_bytes(),
            &u32::from(ONLY_DISK_NUMBER).to_le_bytes(),
            &u32::from(ONLY_DISK_NUMBER).to_le_bytes(),
            &entries.to_le_bytes(),
            &entries.to_le_bytes(),
            &directory_len.to_le_bytes(),
            &offset.to_le_bytes(),
            &ZIP64_END_LOCATOR.to_le_bytes(),
            &u32::from(ONLY_DISK_NUMBER).to_le_bytes(),
            &record_offset.to_le_bytes(),
            &DISK_COUNT.to_le_bytes(),
        ]
        .concat()
    } else {
        Vec::new()
    };
    [
        directory.as_slice(),
        &zip64_records,
        &END_RECORD.to_le_bytes(),
        &ONLY_DISK_NUMBER.to_le_bytes(),
        &ONLY_DISK_NUMBER.to_le_bytes(),
        &count.to_le_bytes(),
        &count.to_le_bytes(),
        &narrow_or_mark(directory_len).to_le_bytes(),
        &narrow_or_mark(offset).to_le_bytes(),
    ]
    .concat()
}

fn needs_zip64(value: u64) -> bool {
    value >= u64::from(ZIP64_MARK)
}

fn narrow_or_mark(value: u64) -> u32 {
    if needs_zip64(value) {
        ZIP64_MARK
    } else {
        narrow(value)
    }
}

fn narrow(value: u64) -> u32 {
    u32::try_from(value).expect("a value below the ZIP64 mark fits in 32 bits")
}

fn zip64_extra(values: &[u64]) -> Vec<u8> {
    let data: Vec<u8> = values
        .iter()
        .flat_map(|value| value.to_le_bytes())
        .collect();
    [
        &ZIP64_EXTRA.to_le_bytes()[..],
        &u16::try_from(data.len())
            .expect("three 64-bit values fit")
            .to_le_bytes(),
        &data,
    ]
    .concat()
}

fn name_len(name: &str) -> u16 {
    u16::try_from(name.len()).expect("the names of a package are short")
}

#[cfg(test)]
mod tests;

fn extra_len(extra: &[u8]) -> u16 {
    u16::try_from(extra.len()).expect("the extra fields of a package are at most 38 bytes")
}
