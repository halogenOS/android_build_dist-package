// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-or-later

use crate::model::{Model, is_literal_state};
use crate::price::{literal_price, matched_literal_price, price, price_0, price_1};

pub(super) fn literal_step_price(
    model: &Model,
    state: usize,
    position: u32,
    previous: u8,
    byte: u8,
    match_byte: u8,
) -> u32 {
    let probs = model.literal_coder(position, previous);
    if is_literal_state(state) {
        literal_price(probs, byte)
    } else {
        matched_literal_price(probs, byte, match_byte)
    }
}

pub(super) fn short_rep_price(model: &Model, state: usize, pos_state: usize) -> u32 {
    price_0(model.is_rep_g0[state]) + price_0(model.is_rep0_long[state][pos_state])
}

pub(super) fn rep0_price(model: &Model, state: usize, pos_state: usize) -> u32 {
    price_1(model.is_match[state][pos_state])
        + price_1(model.is_rep0_long[state][pos_state])
        + price_1(model.is_rep[state])
        + price_0(model.is_rep_g0[state])
}

pub(super) fn pure_rep_price(
    model: &Model,
    rep_index: usize,
    state: usize,
    pos_state: usize,
) -> u32 {
    let g0 = model.is_rep_g0[state];
    if rep_index == 0 {
        return price_0(g0) + price_1(model.is_rep0_long[state][pos_state]);
    }
    let g1 = model.is_rep_g1[state];
    if rep_index == 1 {
        return price_1(g0) + price_0(g1);
    }
    price_1(g0)
        + price_1(g1)
        + price(
            model.is_rep_g2[state],
            u32::try_from(rep_index - 2).expect("below 2"),
        )
}
