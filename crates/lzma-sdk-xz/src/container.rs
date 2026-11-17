// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-or-later

use crate::lzma2;

const STREAM_MAGIC: [u8; 6] = [0xFD, b'7', b'z', b'X', b'Z', 0x00];
const FOOTER_MAGIC: [u8; 2] = *b"YZ";
const STREAM_FLAGS: [u8; 2] = [0x00, 0x00];
const FILTER_LZMA2: u8 = 0x21;
const DICT_PROPS: u8 = 40;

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
    push_varint(
        &mut out,
        u64::try_from(unpadded_size).expect("a length fits 64 bits"),
    );
    push_varint(
        &mut out,
        u64::try_from(input.len()).expect("a length fits 64 bits"),
    );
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
    (0..DICT_PROPS)
        .find(|&prop| u64::from(dict_size) <= u64::from(2 | (prop & 1)) << (prop / 2 + 11))
        .unwrap_or(DICT_PROPS)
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
