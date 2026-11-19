// SPDX-FileCopyrightText: 1995-2026 Jean-loup Gailly
// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: Zlib
// Altered from deflate.c and trees.c of zlib 1.3.2: ported to Rust for the settings of signapk.

use crate::tables::{HEAP_SIZE, MAX_BITS};
use crate::widen::usize_from_u16;

const LENGTH_SLOTS: usize = usize_from_u16(MAX_BITS) + 1;
const MIN_TREE_CODES: usize = 2;

#[derive(Clone, Copy, Default)]
pub(crate) struct HuffmanCode {
    pub(crate) value: u16,
    pub(crate) length: u16,
}

pub(crate) struct TreeKind {
    pub(crate) extra_bits: &'static [u8],
    pub(crate) extra_base: usize,
    pub(crate) symbol_count: usize,
    pub(crate) max_length: u16,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct BlockSize {
    pub(crate) dynamic: u64,
    pub(crate) fixed: u64,
}

impl BlockSize {
    pub(crate) fn add(self, other: Self) -> Self {
        Self {
            dynamic: self.dynamic.wrapping_add(other.dynamic),
            fixed: self.fixed.wrapping_add(other.fixed),
        }
    }
}

pub(crate) struct Tree {
    kind: &'static TreeKind,
    freq: Vec<u16>,
    parent: Vec<usize>,
    codes: Vec<HuffmanCode>,
    code_count: usize,
}

impl Tree {
    pub(crate) fn new(kind: &'static TreeKind) -> Self {
        let nodes = 2 * kind.symbol_count + 1;
        Self {
            kind,
            freq: vec![0; nodes],
            parent: vec![0; nodes],
            codes: vec![HuffmanCode::default(); nodes],
            code_count: 0,
        }
    }

    pub(crate) fn reset(&mut self) {
        self.freq[..self.kind.symbol_count].fill(0);
    }

    pub(crate) fn count(&mut self, symbol: usize) {
        self.freq[symbol] += 1;
    }

    pub(crate) fn count_times(&mut self, symbol: usize, times: u16) {
        self.freq[symbol] += times;
    }

    pub(crate) fn code(&self, symbol: usize) -> HuffmanCode {
        self.codes[symbol]
    }

    pub(crate) fn codes(&self) -> &[HuffmanCode] {
        &self.codes
    }

    pub(crate) fn code_count(&self) -> usize {
        self.code_count
    }

    pub(crate) fn code_len(&self, symbol: usize) -> u16 {
        if symbol < self.code_count {
            self.codes[symbol].length
        } else {
            u16::MAX
        }
    }
}

pub(crate) struct TreeBuilder {
    heap: [usize; HEAP_SIZE],
    heap_len: usize,
    heap_max: usize,
    depth: [u8; HEAP_SIZE],
    bl_count: [u16; LENGTH_SLOTS],
}

impl TreeBuilder {
    pub(crate) fn new() -> Self {
        Self {
            heap: [0; HEAP_SIZE],
            heap_len: 0,
            heap_max: 0,
            depth: [0; HEAP_SIZE],
            bl_count: [0; LENGTH_SLOTS],
        }
    }

    pub(crate) fn build_tree(
        &mut self,
        tree: &mut Tree,
        static_codes: Option<&[HuffmanCode]>,
    ) -> BlockSize {
        let mut size = self.seed_heap(tree, static_codes);
        self.merge_nodes(tree);
        size = size.add(self.gen_bitlen(tree, static_codes));
        gen_codes(&mut tree.codes[..tree.code_count], &self.bl_count);
        size
    }

    fn seed_heap(&mut self, tree: &mut Tree, static_codes: Option<&[HuffmanCode]>) -> BlockSize {
        let mut size = BlockSize::default();
        let mut code_count = 0;
        self.heap_len = 0;
        self.heap_max = HEAP_SIZE;
        for n in 0..tree.kind.symbol_count {
            if tree.freq[n] == 0 {
                tree.codes[n].length = 0;
            } else {
                self.heap_len += 1;
                self.heap[self.heap_len] = n;
                code_count = n + 1;
                self.depth[n] = 0;
            }
        }
        while self.heap_len < MIN_TREE_CODES {
            let node = if code_count <= MIN_TREE_CODES {
                code_count += 1;
                code_count - 1
            } else {
                0
            };
            self.heap_len += 1;
            self.heap[self.heap_len] = node;
            tree.freq[node] = 1;
            self.depth[node] = 0;
            size.dynamic = size.dynamic.wrapping_sub(1);
            if let Some(static_codes) = static_codes {
                size.fixed = size
                    .fixed
                    .wrapping_sub(u64::from(static_codes[node].length));
            }
        }
        tree.code_count = code_count;
        for n in (1..=self.heap_len / 2).rev() {
            self.pqdownheap(tree, n);
        }
        size
    }

    fn merge_nodes(&mut self, tree: &mut Tree) {
        let mut node = tree.kind.symbol_count;
        loop {
            let n = self.heap[1];
            self.heap[1] = self.heap[self.heap_len];
            self.heap_len -= 1;
            self.pqdownheap(tree, 1);
            let m = self.heap[1];
            self.heap_max -= 1;
            self.heap[self.heap_max] = n;
            self.heap_max -= 1;
            self.heap[self.heap_max] = m;
            tree.freq[node] = tree.freq[n] + tree.freq[m];
            self.depth[node] = self.depth[n].max(self.depth[m]) + 1;
            tree.parent[n] = node;
            tree.parent[m] = node;
            self.heap[1] = node;
            node += 1;
            self.pqdownheap(tree, 1);
            if self.heap_len < 2 {
                break;
            }
        }
        self.heap_max -= 1;
        self.heap[self.heap_max] = self.heap[1];
    }

    fn smaller(&self, tree: &Tree, n: usize, m: usize) -> bool {
        tree.freq[n] < tree.freq[m]
            || (tree.freq[n] == tree.freq[m] && self.depth[n] <= self.depth[m])
    }

    fn pqdownheap(&mut self, tree: &Tree, mut k: usize) {
        let v = self.heap[k];
        let mut j = k << 1;
        while j <= self.heap_len {
            if j < self.heap_len && self.smaller(tree, self.heap[j + 1], self.heap[j]) {
                j += 1;
            }
            if self.smaller(tree, v, self.heap[j]) {
                break;
            }
            self.heap[k] = self.heap[j];
            k = j;
            j <<= 1;
        }
        self.heap[k] = v;
    }

    fn gen_bitlen(&mut self, tree: &mut Tree, static_codes: Option<&[HuffmanCode]>) -> BlockSize {
        let (mut size, overflow) = self.assign_lengths(tree, static_codes);
        if overflow > 0 {
            self.limit_lengths(tree.kind.max_length, overflow);
            size.dynamic = size
                .dynamic
                .wrapping_add_signed(self.redistribute_lengths(tree));
        }
        size
    }

    fn assign_lengths(
        &mut self,
        tree: &mut Tree,
        static_codes: Option<&[HuffmanCode]>,
    ) -> (BlockSize, u32) {
        let kind = tree.kind;
        let max_code = tree.code_count - 1;
        let mut size = BlockSize::default();
        self.bl_count.fill(0);
        tree.codes[self.heap[self.heap_max]].length = 0;
        let mut overflow = 0;
        for h in self.heap_max + 1..HEAP_SIZE {
            let n = self.heap[h];
            let mut bits = tree.codes[tree.parent[n]].length + 1;
            if bits > kind.max_length {
                bits = kind.max_length;
                overflow += 1;
            }
            tree.codes[n].length = bits;
            if n > max_code {
                continue;
            }
            self.bl_count[usize::from(bits)] += 1;
            let extra_bit_count = if n >= kind.extra_base {
                u16::from(kind.extra_bits[n - kind.extra_base])
            } else {
                0
            };
            let f = u64::from(tree.freq[n]);
            size.dynamic = size
                .dynamic
                .wrapping_add(f * u64::from(bits + extra_bit_count));
            if let Some(static_codes) = static_codes {
                size.fixed = size
                    .fixed
                    .wrapping_add(f * u64::from(static_codes[n].length + extra_bit_count));
            }
        }
        (size, overflow)
    }

    fn limit_lengths(&mut self, max_length: u16, overflow: u32) {
        let max_length = usize::from(max_length);
        let mut overflow = i64::from(overflow);
        while overflow > 0 {
            let mut bits = max_length - 1;
            while self.bl_count[bits] == 0 {
                bits -= 1;
            }
            self.bl_count[bits] -= 1;
            self.bl_count[bits + 1] += 2;
            self.bl_count[max_length] -= 1;
            overflow -= 2;
        }
    }

    fn redistribute_lengths(&self, tree: &mut Tree) -> i64 {
        let max_code = tree.code_count - 1;
        let mut change: i64 = 0;
        let mut h = HEAP_SIZE;
        for bits in (1..=tree.kind.max_length).rev() {
            let mut n = self.bl_count[usize::from(bits)];
            while n != 0 {
                h -= 1;
                let m = self.heap[h];
                if m > max_code {
                    continue;
                }
                let length = tree.codes[m].length;
                if length != bits {
                    change = change.wrapping_add(
                        (i64::from(bits) - i64::from(length)) * i64::from(tree.freq[m]),
                    );
                    tree.codes[m].length = bits;
                }
                n -= 1;
            }
        }
        change
    }
}

pub(crate) fn gen_codes(codes: &mut [HuffmanCode], bl_count: &[u16; LENGTH_SLOTS]) {
    let mut next_code = [0u16; LENGTH_SLOTS];
    let mut code: u16 = 0;
    for bits in 1..LENGTH_SLOTS {
        code = code.wrapping_add(bl_count[bits - 1]) << 1;
        next_code[bits] = code;
    }
    for entry in codes.iter_mut().filter(|entry| entry.length != 0) {
        let next = &mut next_code[usize::from(entry.length)];
        entry.value = next.reverse_bits() >> (16 - entry.length);
        *next = next.wrapping_add(1);
    }
}

pub(crate) fn count_lengths(codes: &[HuffmanCode]) -> [u16; LENGTH_SLOTS] {
    let mut bl_count = [0; LENGTH_SLOTS];
    for code in codes {
        bl_count[usize::from(code.length)] += 1;
    }
    bl_count
}
