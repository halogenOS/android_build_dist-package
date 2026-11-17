// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-or-later

pub(crate) type Prob = u16;

const BIT_MODEL_TOTAL_BITS: u32 = 11;
pub(crate) const BIT_MODEL_TOTAL: u32 = 1 << BIT_MODEL_TOTAL_BITS;
pub(crate) const PROB_INIT: Prob = 1 << (BIT_MODEL_TOTAL_BITS - 1);
const MOVE_BITS: u32 = 5;
const TOP_VALUE: u32 = 1 << 24;

pub(crate) struct RangeEncoder {
    low: u64,
    range: u32,
    cache: u8,
    cache_size: u64,
    bytes: Vec<u8>,
}

impl RangeEncoder {
    pub(crate) fn new() -> Self {
        Self {
            low: 0,
            range: u32::MAX,
            cache: 0,
            cache_size: 0,
            bytes: Vec::new(),
        }
    }

    pub(crate) fn processed(&self) -> u64 {
        u64::try_from(self.bytes.len()).expect("a length fits 64 bits") + self.cache_size
    }

    pub(crate) fn encode_bit(&mut self, prob: &mut Prob, bit: u32) {
        let p = u32::from(*prob);
        let bound = (self.range >> BIT_MODEL_TOTAL_BITS) * p;
        let updated = if bit == 0 {
            self.range = bound;
            p + ((BIT_MODEL_TOTAL - p) >> MOVE_BITS)
        } else {
            self.low += u64::from(bound);
            self.range -= bound;
            p - (p >> MOVE_BITS)
        };
        *prob = Prob::try_from(updated).expect("a probability is below 2048");
        self.normalize();
    }

    pub(crate) fn encode_direct_bits(&mut self, value: u32, count: u32) {
        for shift in (0..count).rev() {
            self.range >>= 1;
            if (value >> shift) & 1 == 1 {
                self.low += u64::from(self.range);
            }
            self.normalize();
        }
    }

    pub(crate) fn encode_tree(&mut self, probs: &mut [Prob], num_bits: u32, symbol: u32) {
        let mut node = 1;
        for shift in (0..num_bits).rev() {
            let bit = (symbol >> shift) & 1;
            self.encode_bit(&mut probs[node], bit);
            node = (node << 1) | index(bit);
        }
    }

    pub(crate) fn encode_reverse_tree(&mut self, probs: &mut [Prob], num_bits: u32, symbol: u32) {
        let mut node = 1;
        let mut rest = symbol;
        for _ in 0..num_bits {
            let bit = rest & 1;
            rest >>= 1;
            self.encode_bit(&mut probs[node], bit);
            node = (node << 1) | index(bit);
        }
    }

    pub(crate) fn encode_matched_literal(&mut self, probs: &mut [Prob], byte: u8, match_byte: u8) {
        let mut offset = 0x100;
        let mut symbol = u32::from(byte) | 0x100;
        let mut matched = u32::from(match_byte);
        while symbol < 0x1_0000 {
            matched <<= 1;
            let prob = &mut probs[index(offset + (matched & offset) + (symbol >> 8))];
            let bit = (symbol >> 7) & 1;
            symbol <<= 1;
            offset &= !(matched ^ symbol);
            self.encode_bit(prob, bit);
        }
    }

    pub(crate) fn finish(mut self) -> Vec<u8> {
        for _ in 0..5 {
            self.shift_low();
        }
        self.bytes
    }

    fn normalize(&mut self) {
        if self.range < TOP_VALUE {
            self.range <<= 8;
            self.shift_low();
        }
    }

    fn shift_low(&mut self) {
        let [low_0, low_1, low_2, low_3, high, ..] = self.low.to_le_bytes();
        let low = u32::from_le_bytes([low_0, low_1, low_2, low_3]);
        self.low = u64::from(low << 8);
        if low < 0xFF00_0000 || high != 0 {
            self.bytes.push(self.cache.wrapping_add(high));
            self.cache = low_3;
            let carried = 0xFFu8.wrapping_add(high);
            while self.cache_size != 0 {
                self.bytes.push(carried);
                self.cache_size -= 1;
            }
        } else {
            self.cache_size += 1;
        }
    }
}

pub(crate) fn index(value: u32) -> usize {
    usize::try_from(value).expect("usize has at least 32 bits")
}
