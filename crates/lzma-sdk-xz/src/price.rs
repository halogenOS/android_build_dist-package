// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use byte_io::usize_from_u32;

use crate::range_encoder::{BIT_MODEL_TOTAL, Prob};

const MOVE_REDUCING_BITS: u32 = 4;
const BIT_PRICE_SHIFT_BITS: u32 = 4;
const PRICE_TABLE_LEN: usize = 1 << (11 - MOVE_REDUCING_BITS);

pub(crate) const INFINITY_PRICE: u32 = 1 << 30;

pub(crate) const DIRECT_BIT_PRICE: u32 = 1 << BIT_PRICE_SHIFT_BITS;

static PROB_PRICES: [u32; PRICE_TABLE_LEN] = prob_prices();

const fn prob_prices() -> [u32; PRICE_TABLE_LEN] {
    let mut prices = [0; PRICE_TABLE_LEN];
    let mut slot: u32 = 0;
    while usize_from_u32(slot) < PRICE_TABLE_LEN {
        let mut w = (slot << MOVE_REDUCING_BITS) + (1 << (MOVE_REDUCING_BITS - 1));
        let mut bit_count = 0;
        let mut round = 0;
        while round < BIT_PRICE_SHIFT_BITS {
            w *= w;
            bit_count <<= 1;
            while w >= 1 << 16 {
                w >>= 1;
                bit_count += 1;
            }
            round += 1;
        }
        prices[usize_from_u32(slot)] = (11 << BIT_PRICE_SHIFT_BITS) - 15 - bit_count;
        slot += 1;
    }
    prices
}

pub(crate) fn price(prob: Prob, bit: u32) -> u32 {
    let flip = 0u32.wrapping_sub(bit) & (BIT_MODEL_TOTAL - 1);
    PROB_PRICES[usize_from_u32((u32::from(prob) ^ flip) >> MOVE_REDUCING_BITS)]
}

pub(crate) fn price_0(prob: Prob) -> u32 {
    price(prob, 0)
}

pub(crate) fn price_1(prob: Prob) -> u32 {
    price(prob, 1)
}

pub(crate) fn literal_price(probs: &[Prob], byte: u8) -> u32 {
    let mut symbol = u32::from(byte) | 0x100;
    let mut total = 0;
    while symbol >= 2 {
        let bit = symbol & 1;
        symbol >>= 1;
        total += price(probs[usize_from_u32(symbol)], bit);
    }
    total
}

pub(crate) fn matched_literal_price(probs: &[Prob], byte: u8, match_byte: u8) -> u32 {
    let mut offset = 0x100;
    let mut symbol = u32::from(byte) | 0x100;
    let mut matched = u32::from(match_byte);
    let mut total = 0;
    while symbol < 0x1_0000 {
        matched <<= 1;
        total += price(
            probs[usize_from_u32(offset + (matched & offset) + (symbol >> 8))],
            (symbol >> 7) & 1,
        );
        symbol <<= 1;
        offset &= !(matched ^ symbol);
    }
    total
}
