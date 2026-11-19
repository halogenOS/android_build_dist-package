// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use byte_io::usize_from_u32;

use crate::model::{
    ALIGN_BITS, ALIGN_TABLE_SIZE, END_POS_MODEL_INDEX, FULL_DISTANCES, LEN_TO_POS_STATES, Model,
    POS_SLOT_BITS, pos_slot,
};
use crate::price::{DIRECT_BIT_PRICE, price, price_0, price_1};

const DIST_TABLE_SIZE_MAX: usize = 64;
const START_POS_MODEL_INDEX: usize = 4;

pub(crate) struct DistancePrices {
    table_size: usize,
    align: [u32; ALIGN_TABLE_SIZE],
    pos_slot: [[u32; DIST_TABLE_SIZE_MAX]; LEN_TO_POS_STATES],
    full: [[u32; FULL_DISTANCES]; LEN_TO_POS_STATES],
}

impl DistancePrices {
    pub(crate) fn new(dict_size: u32) -> Self {
        let bits = (END_POS_MODEL_INDEX / 2..32)
            .find(|&bits| dict_size <= 1 << bits)
            .unwrap_or(32);
        Self {
            table_size: usize_from_u32(bits * 2),
            align: [0; ALIGN_TABLE_SIZE],
            pos_slot: [[0; DIST_TABLE_SIZE_MAX]; LEN_TO_POS_STATES],
            full: [[0; FULL_DISTANCES]; LEN_TO_POS_STATES],
        }
    }

    pub(crate) fn price(&self, len_state: usize, distance: u32) -> u32 {
        let distance_index = usize_from_u32(distance);
        if distance_index < FULL_DISTANCES {
            self.full[len_state][distance_index]
        } else {
            self.pos_slot[len_state][usize_from_u32(pos_slot(distance))]
                + self.align[distance_index & (ALIGN_TABLE_SIZE - 1)]
        }
    }

    pub(crate) fn fill_align(&mut self, model: &Model) {
        let probs = &model.pos_align;
        for low in 0..ALIGN_TABLE_SIZE / 2 {
            let mut total = 0;
            let mut symbol = low;
            let mut node = 1;
            for _ in 0..ALIGN_BITS - 1 {
                let bit = symbol & 1;
                symbol >>= 1;
                total += price(probs[node], bit_of(bit));
                node = (node << 1) + bit;
            }
            let prob = probs[node];
            self.align[low] = total + price_0(prob);
            self.align[low + ALIGN_TABLE_SIZE / 2] = total + price_1(prob);
        }
    }

    pub(crate) fn fill_distances(&mut self, model: &Model) {
        let mut footer_prices = [0u32; FULL_DISTANCES];
        for pair in START_POS_MODEL_INDEX / 2..FULL_DISTANCES / 2 {
            let slot = usize_from_u32(pos_slot(u32::try_from(pair).expect("below 64")));
            let mut footer_bits = (slot >> 1) - 1;
            let base = (2 | (slot & 1)) << footer_bits;
            let probs = &model.pos_encoders[base * 2..];
            let offset = 1 << footer_bits;
            let mut total = 0;
            let mut node = 1;
            let mut symbol = pair;
            while footer_bits != 0 {
                let bit = symbol & 1;
                symbol >>= 1;
                total += price(probs[node], bit_of(bit));
                node = (node << 1) + bit;
                footer_bits -= 1;
            }
            let prob = probs[node];
            footer_prices[base + pair] = total + price_0(prob);
            footer_prices[base + pair + offset] = total + price_1(prob);
        }

        let half_table = (self.table_size + 1) >> 1;
        for (len_state, slot_prices) in self.pos_slot.iter_mut().enumerate() {
            let probs = &model.pos_slot[len_state];
            for slot in 0..half_table {
                let mut symbol = slot + (1 << (POS_SLOT_BITS - 1));
                let mut total = 0;
                for _ in 0..POS_SLOT_BITS - 1 {
                    let bit = symbol & 1;
                    symbol >>= 1;
                    total += price(probs[symbol], bit_of(bit));
                }
                let prob = probs[slot + (1 << (POS_SLOT_BITS - 1))];
                slot_prices[slot * 2] = total + price_0(prob);
                slot_prices[slot * 2 + 1] = total + price_1(prob);
            }
            let mut direct = (END_POS_MODEL_INDEX / 2 - 1 - ALIGN_BITS) * DIRECT_BIT_PRICE;
            for slot in usize_from_u32(END_POS_MODEL_INDEX / 2)..half_table {
                slot_prices[slot * 2] += direct;
                slot_prices[slot * 2 + 1] += direct;
                direct += DIRECT_BIT_PRICE;
            }

            let full = &mut self.full[len_state];
            full[..START_POS_MODEL_INDEX].copy_from_slice(&slot_prices[..START_POS_MODEL_INDEX]);
            for distance in (START_POS_MODEL_INDEX..FULL_DISTANCES).step_by(2) {
                let slot_price = slot_prices
                    [usize_from_u32(pos_slot(u32::try_from(distance).expect("below 128")))];
                full[distance] = slot_price + footer_prices[distance];
                full[distance + 1] = slot_price + footer_prices[distance + 1];
            }
        }
    }
}

fn bit_of(bit: usize) -> u32 {
    u32::try_from(bit).expect("a bit fits 32 bits")
}
