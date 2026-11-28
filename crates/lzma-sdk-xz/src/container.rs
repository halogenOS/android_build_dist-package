// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

//! The fields of the .xz file format, version 1.2.1
//! (<https://tukaani.org/xz/xz-file-format.txt>, sections 2 to 5, checked on 2026-11-28).

use byte_io::to_len;

use crate::lzma2;

pub(crate) const STREAM_MAGIC: [u8; 6] = [0xFD, b'7', b'z', b'X', b'Z', 0x00];
pub(crate) const FOOTER_MAGIC: [u8; 2] = *b"YZ";
pub(crate) const INDEX_INDICATOR: u8 = 0x00;
pub(crate) const FILTER_LZMA2: u8 = 0x21;
const STREAM_FLAGS: [u8; 2] = [0x00, Check::None.id()];
const LARGEST_DICT_PROP: u8 = 40;

/// The check of the uncompressed bytes of each block (section 2.1.1.2), of the types that a
/// reader should support and the two that it may support.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Check {
    None,
    Crc32,
    Crc64,
    Sha256,
}

impl Check {
    pub(crate) const fn id(self) -> u8 {
        match self {
            Self::None => 0x00,
            Self::Crc32 => 0x01,
            Self::Crc64 => 0x04,
            Self::Sha256 => 0x0A,
        }
    }

    pub(crate) const fn len(self) -> usize {
        match self {
            Self::None => 0,
            Self::Crc32 => 4,
            Self::Crc64 => 8,
            Self::Sha256 => 32,
        }
    }

    pub(crate) fn of_id(id: u8) -> Option<Self> {
        [Self::None, Self::Crc32, Self::Crc64, Self::Sha256]
            .into_iter()
            .find(|check| check.id() == id)
    }
}

/// The dictionary size of the LZMA2 property `prop` (section 5.3.1), none for a property above the
/// largest.
pub(crate) fn dict_size_of_prop(prop: u8) -> Option<u32> {
    match prop {
        LARGEST_DICT_PROP => Some(u32::MAX),
        _ if prop < LARGEST_DICT_PROP => Some(u32::from(2 | (prop & 1)) << (prop / 2 + 11)),
        _ => None,
    }
}

pub(crate) fn write_stream(input: &[u8], dict_size: u32) -> Vec<u8> {
    let mut out = STREAM_MAGIC.to_vec();
    out.extend_from_slice(&STREAM_FLAGS);
    push_crc(&mut out, &STREAM_FLAGS);

    let block_start = out.len();
    let header = [
        0x02,
        0x00,
        FILTER_LZMA2,
        0x01,
        dict_size_prop(dict_size),
        0x00,
        0x00,
        0x00,
    ];
    out.extend_from_slice(&header);
    push_crc(&mut out, &header);
    out.extend(lzma2::encode(input, dict_size));
    let unpadded_size = out.len() - block_start;
    pad_to_four(&mut out, block_start);

    let index_start = out.len();
    out.push(0x00);
    push_varint(&mut out, 1);
    push_varint(&mut out, to_len(unpadded_size));
    push_varint(&mut out, to_len(input.len()));
    pad_to_four(&mut out, index_start);
    let index = out[index_start..].to_vec();
    push_crc(&mut out, &index);

    let backward_size = u32::try_from((out.len() - index_start) / 4 - 1)
        .expect("the index of one block is a few bytes");
    let mut footer = backward_size.to_le_bytes().to_vec();
    footer.extend_from_slice(&STREAM_FLAGS);
    push_crc(&mut out, &footer);
    out.extend_from_slice(&footer);
    out.extend_from_slice(&FOOTER_MAGIC);
    out
}

fn dict_size_prop(dict_size: u32) -> u8 {
    (0..LARGEST_DICT_PROP)
        .find(|&prop| dict_size_of_prop(prop).is_some_and(|size| dict_size <= size))
        .unwrap_or(LARGEST_DICT_PROP)
}

fn push_crc(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&crc32fast::hash(bytes).to_le_bytes());
}

fn push_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(u8::try_from(value & 0x7F).expect("masked to 7 bits") | 0x80);
        value >>= 7;
    }
    out.push(u8::try_from(value).expect("below 0x80"));
}

fn pad_to_four(out: &mut Vec<u8>, start: usize) {
    while !(out.len() - start).is_multiple_of(4) {
        out.push(0);
    }
}
