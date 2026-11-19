// SPDX-FileCopyrightText: 1995-2026 Jean-loup Gailly
// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: Zlib
// Altered from deflate.c and trees.c of zlib 1.3.2: ported to Rust for the settings of signapk.

use std::sync::LazyLock;

use crate::huffman::{
    BlockSize, HuffmanCode, Tree, TreeBuilder, TreeKind, count_lengths, gen_codes,
};
use crate::tables::{
    BASE_DIST, BASE_LENGTH, BIT_LENGTH_CODE_BITS, BIT_LENGTH_CODES, BL_ORDER, DISTANCE_CODES,
    END_BLOCK, EXTRA_BLBITS, EXTRA_DBITS, EXTRA_LBITS, HCLEN_BITS, HDIST_BITS, HLIT_BITS,
    LENGTH_CODE, LITERAL_LENGTH_CODES, LITERALS, MAX_BITS, MAX_BL_BITS, MEM_LEVEL,
    MIN_BIT_LENGTH_CODES, MIN_DISTANCE_CODES, MIN_LITERAL_LENGTH_CODES, RepeatCode, distance_code,
};

const SYMBOLS_PER_BLOCK: usize = (1 << (MEM_LEVEL + 6)) - 1;

const BLOCK_HEADER_BITS: u32 = 3;
const STORED_LENGTH_BYTES: u64 = 4;

#[derive(Clone, Copy)]
enum BlockType {
    Stored,
    Static,
    Dynamic,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum BlockEnd {
    More,
    Final,
}

impl BlockType {
    fn header(self, end: BlockEnd) -> u32 {
        let block_type = match self {
            Self::Stored => 0,
            Self::Static => 1,
            Self::Dynamic => 2,
        };
        (block_type << 1) | u32::from(end == BlockEnd::Final)
    }
}

static LITERAL_KIND: TreeKind = TreeKind {
    extra_bits: &EXTRA_LBITS,
    extra_base: LITERALS + 1,
    symbol_count: LITERAL_LENGTH_CODES,
    max_length: MAX_BITS,
};
static DISTANCE_KIND: TreeKind = TreeKind {
    extra_bits: &EXTRA_DBITS,
    extra_base: 0,
    symbol_count: DISTANCE_CODES,
    max_length: MAX_BITS,
};
static BIT_LENGTH_KIND: TreeKind = TreeKind {
    extra_bits: &EXTRA_BLBITS,
    extra_base: 0,
    symbol_count: BIT_LENGTH_CODES,
    max_length: MAX_BL_BITS,
};

struct StaticTrees {
    literals: [HuffmanCode; LITERAL_LENGTH_CODES + 2],
    distances: [HuffmanCode; DISTANCE_CODES],
}

static STATIC_TREES: LazyLock<StaticTrees> = LazyLock::new(|| {
    let mut literals = [HuffmanCode::default(); LITERAL_LENGTH_CODES + 2];
    for (n, code) in literals.iter_mut().enumerate() {
        code.length = match n {
            0..=143 | 280.. => 8,
            144..=255 => 9,
            _ => 7,
        };
    }
    let bl_count = count_lengths(&literals);
    gen_codes(&mut literals, &bl_count);
    let mut distances = [HuffmanCode {
        value: 0,
        length: 5,
    }; DISTANCE_CODES];
    for (n, code) in (0u16..).zip(distances.iter_mut()) {
        code.value = n.reverse_bits() >> (16 - code.length);
    }
    StaticTrees {
        literals,
        distances,
    }
});

#[derive(Clone, Copy)]
enum Symbol {
    Literal(u8),
    Match { distance_less_one: u16, length: u8 },
}

enum LengthRun {
    Single { len: u16, count: u16 },
    Repeat { len: u16, count: u16, differs: bool },
    Zeros { code: RepeatCode, count: u16 },
}

struct BitWriter {
    out: Vec<u8>,
    buf: u64,
    valid: u32,
}

impl BitWriter {
    fn send_bits(&mut self, value: u32, length: u32) {
        self.buf |= u64::from(value) << self.valid;
        self.valid += length;
        while self.valid >= 8 {
            self.out.push(self.buf.to_le_bytes()[0]);
            self.buf >>= 8;
            self.valid -= 8;
        }
    }

    fn send_code(&mut self, code: HuffmanCode) {
        self.send_bits(u32::from(code.value), u32::from(code.length));
    }

    fn send_repeat(&mut self, codes: &Tree, code: RepeatCode, count: u16) {
        self.send_code(codes.code(code.symbol()));
        self.send_bits(u32::from(count - code.min_count()), code.extra_bits());
    }

    fn windup(&mut self) {
        if self.valid > 0 {
            self.send_bits(0, 8 - self.valid);
        }
    }
}

pub(crate) struct BlockWriter {
    symbols: Vec<Symbol>,
    literals: Tree,
    distances: Tree,
    bit_lengths: Tree,
    builder: TreeBuilder,
    bits: BitWriter,
}

impl BlockWriter {
    pub(crate) fn new() -> Self {
        let mut writer = Self {
            symbols: Vec::with_capacity(SYMBOLS_PER_BLOCK),
            literals: Tree::new(&LITERAL_KIND),
            distances: Tree::new(&DISTANCE_KIND),
            bit_lengths: Tree::new(&BIT_LENGTH_KIND),
            builder: TreeBuilder::new(),
            bits: BitWriter {
                out: Vec::new(),
                buf: 0,
                valid: 0,
            },
        };
        writer.init_block();
        writer
    }

    pub(crate) fn into_output(self) -> Vec<u8> {
        self.bits.out
    }

    fn init_block(&mut self) {
        self.literals.reset();
        self.distances.reset();
        self.bit_lengths.reset();
        self.literals.count(END_BLOCK);
        self.symbols.clear();
    }

    pub(crate) fn tally_literal(&mut self, byte: u8) {
        self.symbols.push(Symbol::Literal(byte));
        self.literals.count(usize::from(byte));
    }

    pub(crate) fn tally_match(&mut self, distance: u16, length: u8) {
        let distance_less_one = distance - 1;
        self.symbols.push(Symbol::Match {
            distance_less_one,
            length,
        });
        self.literals
            .count(usize::from(LENGTH_CODE[usize::from(length)]) + LITERALS + 1);
        self.distances
            .count(distance_code(usize::from(distance_less_one)));
    }

    pub(crate) fn is_full(&self) -> bool {
        self.symbols.len() == SYMBOLS_PER_BLOCK
    }

    pub(crate) fn flush_block(&mut self, stored: Option<&[u8]>, end: BlockEnd) {
        let static_trees = &*STATIC_TREES;
        let (max_blindex, size) = self.build_trees(static_trees);
        let to_bytes = |bits: u64| bits.wrapping_add(u64::from(BLOCK_HEADER_BITS) + 7) >> 3;
        let static_bytes = to_bytes(size.fixed);
        let shortest_bytes = to_bytes(size.dynamic).min(static_bytes);
        match stored {
            Some(bytes) if to_u64(bytes.len()) + STORED_LENGTH_BYTES <= shortest_bytes => {
                self.bits
                    .send_bits(BlockType::Stored.header(end), BLOCK_HEADER_BITS);
                self.bits.windup();
                let len = u16::try_from(bytes.len())
                    .expect("the block start is inside the 64 KiB window");
                self.bits.out.extend_from_slice(&len.to_le_bytes());
                self.bits.out.extend_from_slice(&(!len).to_le_bytes());
                self.bits.out.extend_from_slice(bytes);
            }
            _ if static_bytes == shortest_bytes => {
                self.bits
                    .send_bits(BlockType::Static.header(end), BLOCK_HEADER_BITS);
                compress_symbols(
                    &mut self.bits,
                    &self.symbols,
                    &static_trees.literals,
                    &static_trees.distances,
                );
            }
            _ => {
                self.bits
                    .send_bits(BlockType::Dynamic.header(end), BLOCK_HEADER_BITS);
                self.send_all_trees(max_blindex + 1);
                compress_symbols(
                    &mut self.bits,
                    &self.symbols,
                    self.literals.codes(),
                    self.distances.codes(),
                );
            }
        }
        self.init_block();
        if end == BlockEnd::Final {
            self.bits.windup();
        }
    }

    fn build_trees(&mut self, static_trees: &StaticTrees) -> (usize, BlockSize) {
        let size = self
            .builder
            .build_tree(&mut self.literals, Some(&static_trees.literals))
            .add(
                self.builder
                    .build_tree(&mut self.distances, Some(&static_trees.distances)),
            );
        let (max_blindex, bit_length_size) = self.build_bl_tree();
        (max_blindex, size.add(bit_length_size))
    }

    fn build_bl_tree(&mut self) -> (usize, BlockSize) {
        for tree in [&self.literals, &self.distances] {
            let bit_lengths = &mut self.bit_lengths;
            for_each_length_run(tree, |run| match run {
                LengthRun::Single { len, count } => {
                    bit_lengths.count_times(usize::from(len), count);
                }
                LengthRun::Repeat { len, differs, .. } => {
                    if differs {
                        bit_lengths.count(usize::from(len));
                    }
                    bit_lengths.count(RepeatCode::Previous.symbol());
                }
                LengthRun::Zeros { code, .. } => bit_lengths.count(code.symbol()),
            });
        }
        let mut size = self.builder.build_tree(&mut self.bit_lengths, None);
        let max_blindex = (MIN_BIT_LENGTH_CODES - 1..BIT_LENGTH_CODES)
            .rev()
            .find(|&index| self.bit_lengths.code(BL_ORDER[index]).length != 0)
            .unwrap_or(MIN_BIT_LENGTH_CODES - 2);
        let header_bits = u64::from(BIT_LENGTH_CODE_BITS) * (to_u64(max_blindex) + 1)
            + u64::from(HLIT_BITS + HDIST_BITS + HCLEN_BITS);
        size.dynamic = size.dynamic.wrapping_add(header_bits);
        (max_blindex, size)
    }

    fn send_all_trees(&mut self, bit_length_code_count: usize) {
        let count_bits = |count: usize, base: usize| {
            u32::try_from(count - base).expect("a tree has fewer than 2^32 codes")
        };
        self.bits.send_bits(
            count_bits(self.literals.code_count(), MIN_LITERAL_LENGTH_CODES),
            HLIT_BITS,
        );
        self.bits.send_bits(
            count_bits(self.distances.code_count(), MIN_DISTANCE_CODES),
            HDIST_BITS,
        );
        self.bits.send_bits(
            count_bits(bit_length_code_count, MIN_BIT_LENGTH_CODES),
            HCLEN_BITS,
        );
        for &symbol in &BL_ORDER[..bit_length_code_count] {
            self.bits.send_bits(
                u32::from(self.bit_lengths.code(symbol).length),
                BIT_LENGTH_CODE_BITS,
            );
        }
        for tree in [&self.literals, &self.distances] {
            let codes = &self.bit_lengths;
            let bits = &mut self.bits;
            for_each_length_run(tree, |run| match run {
                LengthRun::Single { len, count } => {
                    for _ in 0..count {
                        bits.send_code(codes.code(usize::from(len)));
                    }
                }
                LengthRun::Repeat {
                    len,
                    count,
                    differs,
                } => {
                    let mut repeats = count;
                    if differs {
                        bits.send_code(codes.code(usize::from(len)));
                        repeats -= 1;
                    }
                    bits.send_repeat(codes, RepeatCode::Previous, repeats);
                }
                LengthRun::Zeros { code, count } => bits.send_repeat(codes, code, count),
            });
        }
    }
}

fn compress_symbols(
    bits: &mut BitWriter,
    symbols: &[Symbol],
    literals: &[HuffmanCode],
    distances: &[HuffmanCode],
) {
    for &symbol in symbols {
        match symbol {
            Symbol::Literal(byte) => bits.send_code(literals[usize::from(byte)]),
            Symbol::Match {
                distance_less_one,
                length,
            } => {
                let code = usize::from(LENGTH_CODE[usize::from(length)]);
                bits.send_code(literals[code + LITERALS + 1]);
                let extra = u32::from(EXTRA_LBITS[code]);
                if extra != 0 {
                    bits.send_bits(u32::from(u16::from(length) - BASE_LENGTH[code]), extra);
                }
                let code = distance_code(usize::from(distance_less_one));
                bits.send_code(distances[code]);
                let extra = u32::from(EXTRA_DBITS[code]);
                if extra != 0 {
                    bits.send_bits(u32::from(distance_less_one - BASE_DIST[code]), extra);
                }
            }
        }
    }
    bits.send_code(literals[END_BLOCK]);
}

fn for_each_length_run(tree: &Tree, mut on_run: impl FnMut(LengthRun)) {
    let limits = |next: u16, repeats_current: bool| {
        if next == 0 {
            (
                RepeatCode::ZeroLong.max_count(),
                RepeatCode::ZeroLong
                    .min_count()
                    .min(RepeatCode::ZeroShort.min_count()),
            )
        } else if repeats_current {
            (
                RepeatCode::Previous.max_count(),
                RepeatCode::Previous.min_count(),
            )
        } else {
            (
                RepeatCode::Previous.max_count() + 1,
                RepeatCode::Previous.min_count() + 1,
            )
        }
    };
    let mut prevlen = None;
    let mut nextlen = tree.code_len(0);
    let mut count: u16 = 0;
    let (mut max_count, mut min_count) = limits(nextlen, false);
    for n in 0..tree.code_count() {
        let curlen = nextlen;
        nextlen = tree.code_len(n + 1);
        count += 1;
        if count < max_count && curlen == nextlen {
            continue;
        }
        on_run(if count < min_count {
            LengthRun::Single { len: curlen, count }
        } else if curlen != 0 {
            LengthRun::Repeat {
                len: curlen,
                count,
                differs: prevlen != Some(curlen),
            }
        } else if count <= RepeatCode::ZeroShort.max_count() {
            LengthRun::Zeros {
                code: RepeatCode::ZeroShort,
                count,
            }
        } else {
            LengthRun::Zeros {
                code: RepeatCode::ZeroLong,
                count,
            }
        });
        count = 0;
        prevlen = Some(curlen);
        (max_count, min_count) = limits(nextlen, curlen == nextlen);
    }
}

fn to_u64(value: usize) -> u64 {
    u64::try_from(value).expect("a usize of a Rust target fits a u64")
}
