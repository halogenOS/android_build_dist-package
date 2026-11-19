// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use byte_io::usize_from_u32;

use crate::price::{price, price_0, price_1};
use crate::range_encoder::{PROB_INIT, Prob, RangeEncoder};

const LOW_BITS: u32 = 3;
const LOW_SYMBOLS: u32 = 1 << LOW_BITS;
const HIGH_BITS: u32 = 8;
const HIGH_SYMBOLS: u32 = 1 << HIGH_BITS;
const SYMBOLS: u32 = LOW_SYMBOLS * 2 + HIGH_SYMBOLS;
const LOW: usize = usize_from_u32(LOW_SYMBOLS);
const POS_STATES_MAX: usize = 1 << 4;

pub(crate) const MATCH_LEN_MIN: u32 = 2;
pub(crate) const MATCH_LEN_MAX: u32 = MATCH_LEN_MIN + SYMBOLS - 1;

#[derive(Clone)]
pub(crate) struct LengthModel {
    low: [Prob; POS_STATES_MAX << (LOW_BITS + 1)],
    high: [Prob; usize_from_u32(HIGH_SYMBOLS)],
}

impl LengthModel {
    pub(crate) fn new() -> Self {
        Self {
            low: [PROB_INIT; POS_STATES_MAX << (LOW_BITS + 1)],
            high: [PROB_INIT; usize_from_u32(HIGH_SYMBOLS)],
        }
    }

    pub(crate) fn encode(&mut self, rc: &mut RangeEncoder, symbol: u32, pos_state: usize) {
        let base = if symbol < LOW_SYMBOLS {
            rc.encode_bit(&mut self.low[0], 0);
            0
        } else {
            rc.encode_bit(&mut self.low[0], 1);
            if symbol >= LOW_SYMBOLS * 2 {
                rc.encode_bit(&mut self.low[LOW], 1);
                rc.encode_tree(&mut self.high, HIGH_BITS, symbol - 2 * LOW_SYMBOLS);
                return;
            }
            rc.encode_bit(&mut self.low[LOW], 0);
            LOW_SYMBOLS
        };
        let tree = usize_from_u32(base) + (pos_state << (LOW_BITS + 1));
        rc.encode_tree(&mut self.low[tree..tree + LOW], LOW_BITS, symbol - base);
    }
}

pub(crate) struct LengthPrices {
    table_size: usize,
    prices: Box<[[u32; usize_from_u32(SYMBOLS)]]>,
}

impl LengthPrices {
    pub(crate) fn new(fast_bytes: u32) -> Self {
        Self {
            table_size: usize_from_u32(fast_bytes + 1 - MATCH_LEN_MIN),
            prices: vec![[0; usize_from_u32(SYMBOLS)]; POS_STATES_MAX].into_boxed_slice(),
        }
    }

    pub(crate) fn price(&self, pos_state: usize, len: u32) -> u32 {
        self.prices[pos_state][usize_from_u32(len - MATCH_LEN_MIN)]
    }

    pub(crate) fn update(&mut self, num_pos_states: usize, model: &LengthModel) {
        let choice = model.low[0];
        let mut high_base = price_1(choice);
        let low_base = price_0(choice);
        let mid_base = high_base + price_0(model.low[LOW]);
        for (pos_state, prices) in self.prices.iter_mut().enumerate().take(num_pos_states) {
            let probs = &model.low[pos_state << (LOW_BITS + 1)..];
            set_prices_3(&probs[..LOW], low_base, &mut prices[..LOW]);
            set_prices_3(&probs[LOW..2 * LOW], mid_base, &mut prices[LOW..2 * LOW]);
        }

        if self.table_size <= LOW * 2 {
            return;
        }
        let probs = &model.high;
        let prices = &mut self.prices[0][LOW * 2..];
        let mut pair = (self.table_size - (LOW * 2 - 1)) >> 1;
        high_base += price_1(model.low[LOW]);
        loop {
            pair -= 1;
            let mut symbol = pair + (1 << (HIGH_BITS - 1));
            let mut total = high_base;
            while symbol >= 2 {
                let bit = u32::try_from(symbol & 1).expect("a bit fits 32 bits");
                symbol >>= 1;
                total += price(probs[symbol], bit);
            }
            let prob = probs[pair + (1 << (HIGH_BITS - 1))];
            prices[pair * 2] = total + price_0(prob);
            prices[pair * 2 + 1] = total + price_1(prob);
            if pair == 0 {
                break;
            }
        }
        let shared = self.table_size - LOW * 2;
        let (first, rest) = self.prices.split_at_mut(1);
        for prices in rest.iter_mut().take(num_pos_states - 1) {
            prices[LOW * 2..LOW * 2 + shared].copy_from_slice(&first[0][LOW * 2..LOW * 2 + shared]);
        }
    }
}

fn set_prices_3(probs: &[Prob], start: u32, prices: &mut [u32]) {
    for symbol in (0..8).step_by(2) {
        let total = start
            + price(
                probs[1],
                u32::try_from(symbol >> 2).expect("a bit fits 32 bits"),
            )
            + price(
                probs[2 + (symbol >> 2)],
                u32::try_from((symbol >> 1) & 1).expect("a bit fits 32 bits"),
            );
        let prob = probs[4 + (symbol >> 1)];
        prices[symbol] = total + price_0(prob);
        prices[symbol + 1] = total + price_1(prob);
    }
}
