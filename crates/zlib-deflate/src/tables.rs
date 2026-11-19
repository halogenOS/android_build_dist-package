// SPDX-FileCopyrightText: 1995-2026 Jean-loup Gailly
// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: Zlib
// Altered from deflate.c and trees.c of zlib 1.3.2: ported to Rust for the settings of signapk.

use crate::widen::{usize_from_u8, usize_from_u16};

pub(crate) const WINDOW_BITS: usize = 15;
pub(crate) const MEM_LEVEL: usize = 8;

pub(crate) const MIN_MATCH: usize = 3;
pub(crate) const MAX_MATCH: usize = 258;
pub(crate) const MAX_BITS: u16 = 15;
pub(crate) const MAX_BL_BITS: u16 = 7;
pub(crate) const LENGTH_CODES: usize = 29;
pub(crate) const LITERALS: usize = 256;
pub(crate) const END_BLOCK: usize = 256;
pub(crate) const LITERAL_LENGTH_CODES: usize = LITERALS + 1 + LENGTH_CODES;
pub(crate) const DISTANCE_CODES: usize = 30;
pub(crate) const BIT_LENGTH_CODES: usize = 19;
pub(crate) const HEAP_SIZE: usize = 2 * LITERAL_LENGTH_CODES + 1;

pub(crate) const HLIT_BITS: u32 = 5;
pub(crate) const HDIST_BITS: u32 = 5;
pub(crate) const HCLEN_BITS: u32 = 4;
pub(crate) const BIT_LENGTH_CODE_BITS: u32 = 3;
pub(crate) const MIN_LITERAL_LENGTH_CODES: usize = 257;
pub(crate) const MIN_DISTANCE_CODES: usize = 1;
pub(crate) const MIN_BIT_LENGTH_CODES: usize = 4;

#[derive(Clone, Copy)]
pub(crate) enum RepeatCode {
    Previous,
    ZeroShort,
    ZeroLong,
}

impl RepeatCode {
    pub(crate) const fn symbol(self) -> usize {
        match self {
            Self::Previous => 16,
            Self::ZeroShort => 17,
            Self::ZeroLong => 18,
        }
    }

    pub(crate) const fn min_count(self) -> u16 {
        match self {
            Self::Previous | Self::ZeroShort => 3,
            Self::ZeroLong => 11,
        }
    }

    pub(crate) const fn max_count(self) -> u16 {
        match self {
            Self::Previous => 6,
            Self::ZeroShort => 10,
            Self::ZeroLong => 138,
        }
    }

    pub(crate) const fn extra_bits(self) -> u32 {
        match self {
            Self::Previous => 2,
            Self::ZeroShort => 3,
            Self::ZeroLong => 7,
        }
    }
}

pub(crate) const EXTRA_LBITS: [u8; LENGTH_CODES] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
pub(crate) const EXTRA_DBITS: [u8; DISTANCE_CODES] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
pub(crate) const EXTRA_BLBITS: [u8; BIT_LENGTH_CODES] =
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 7];
pub(crate) const BL_ORDER: [usize; BIT_LENGTH_CODES] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

pub(crate) fn distance_code(distance_less_one: usize) -> usize {
    usize::from(if distance_less_one < 256 {
        DIST_CODE[distance_less_one]
    } else {
        DIST_CODE[256 + (distance_less_one >> 7)]
    })
}

const DIRECT_DISTANCE_CODES: u8 = 16;

struct CodeTables {
    length_code: [u8; 256],
    base_length: [u16; LENGTH_CODES],
    dist_code: [u8; 512],
    base_dist: [u16; DISTANCE_CODES],
}

const CODE_TABLES: CodeTables = build_code_tables();
pub(crate) const LENGTH_CODE: [u8; 256] = CODE_TABLES.length_code;
pub(crate) const BASE_LENGTH: [u16; LENGTH_CODES] = CODE_TABLES.base_length;
pub(crate) const DIST_CODE: [u8; 512] = CODE_TABLES.dist_code;
pub(crate) const BASE_DIST: [u16; DISTANCE_CODES] = CODE_TABLES.base_dist;

const fn build_code_tables() -> CodeTables {
    let mut tables = CodeTables {
        length_code: [0; 256],
        base_length: [0; LENGTH_CODES],
        dist_code: [0; 512],
        base_dist: [0; DISTANCE_CODES],
    };
    let mut length: u16 = 0;
    let mut code: u8 = 0;
    while usize_from_u8(code) < LENGTH_CODES - 1 {
        tables.base_length[usize_from_u8(code)] = length;
        let mut n = 0;
        while n < 1 << EXTRA_LBITS[usize_from_u8(code)] {
            tables.length_code[usize_from_u16(length)] = code;
            length += 1;
            n += 1;
        }
        code += 1;
    }
    let longest_match_length = usize_from_u16(length) - 1;
    tables.length_code[longest_match_length] = code;
    let mut distance: u16 = 0;
    code = 0;
    while code < DIRECT_DISTANCE_CODES {
        tables.base_dist[usize_from_u8(code)] = distance;
        let mut n = 0;
        while n < 1 << EXTRA_DBITS[usize_from_u8(code)] {
            tables.dist_code[usize_from_u16(distance)] = code;
            distance += 1;
            n += 1;
        }
        code += 1;
    }
    distance >>= 7;
    while usize_from_u8(code) < DISTANCE_CODES {
        tables.base_dist[usize_from_u8(code)] = distance << 7;
        let mut n = 0;
        while n < 1 << (EXTRA_DBITS[usize_from_u8(code)] - 7) {
            tables.dist_code[256 + usize_from_u16(distance)] = code;
            distance += 1;
            n += 1;
        }
        code += 1;
    }
    tables
}
