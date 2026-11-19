// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use byte_io::usize_from_u32;

use super::prices::{literal_step_price, pure_rep_price, short_rep_price};
use super::{Candidate, Reps, Start, common_len};

use crate::encoder::{FAST_BYTES, LzmaEncoder, MARK_LIT};
use crate::length::MATCH_LEN_MAX;
use crate::model::{NUM_REPS, PB_MASK, len_to_pos_state};
use crate::price::{price_0, price_1};

impl LzmaEncoder<'_> {
    pub(super) fn start_search(&mut self, position: u32) -> Start {
        let (main_len, num_pairs) = if self.additional_offset == 0 {
            self.read_match_distances()
        } else {
            (self.longest_match_len, self.num_pairs)
        };
        if self.num_avail < 2 {
            self.back_res = MARK_LIT;
            return Start::Step(1);
        }
        let data = self.finder.data();
        let at = self.finder.position() - 1;
        let reps = self.model.reps;
        let (rep_lens, rep_max) = rep_lengths(data, at, &reps, self.num_avail.min(MATCH_LEN_MAX));

        if rep_lens[rep_max] >= FAST_BYTES {
            self.back_res = u32::try_from(rep_max).expect("below 4");
            let len = rep_lens[rep_max];
            self.skip(len - 1);
            return Start::Step(len);
        }
        if main_len >= FAST_BYTES {
            self.back_res = self.matches[num_pairs - 1] + NUM_REPS;
            self.skip(main_len - 1);
            return Start::Step(main_len);
        }

        let cur_byte = data[at];
        let match_byte = data[at - usize_from_u32(reps[0])];
        let last = rep_lens[rep_max].max(main_len);
        if last < 2 && cur_byte != match_byte {
            self.back_res = MARK_LIT;
            return Start::Step(1);
        }

        let state = self.model.state;
        self.opt[0].state = state;
        let pos_state = usize_from_u32(position & PB_MASK);
        let model = &self.model;
        let is_match = model.is_match[state][pos_state];
        let literal = Candidate::literal(
            price_0(is_match)
                + literal_step_price(model, state, position, data[at - 1], cur_byte, match_byte),
        );
        let match_price = price_1(is_match);
        let rep_match_price = match_price + price_1(model.is_rep[state]);
        let short_rep_price = rep_match_price + short_rep_price(model, state, pos_state);
        let normal_match_price = match_price + price_0(model.is_rep[state]);
        let rep_prices: [u32; usize_from_u32(NUM_REPS)] = std::array::from_fn(|rep_index| {
            rep_match_price + pure_rep_price(model, rep_index, state, pos_state)
        });

        self.record(1, literal);
        if match_byte == cur_byte && rep_lens[0] == 0 {
            self.offer(1, Candidate::short_rep(short_rep_price));
            if last < 2 {
                self.back_res = self.opt[1].dist;
                return Start::Step(1);
            }
        }
        self.opt[0].reps = reps;

        for (rep_index, (&rep_len, &base)) in rep_lens.iter().zip(&rep_prices).enumerate() {
            for len in (2..=rep_len).rev() {
                self.offer(
                    usize_from_u32(len),
                    Candidate {
                        price: base + self.rep_len_prices.price(pos_state, len),
                        len,
                        dist: u32::try_from(rep_index).expect("below 4"),
                        extra: 0,
                    },
                );
            }
        }

        let first_len = rep_lens[0] + 1;
        if first_len <= main_len {
            self.offer_matches(first_len.max(2), num_pairs, normal_match_price, pos_state);
        }
        Start::Search { last, reps }
    }

    fn offer_matches(&mut self, first_len: u32, num_pairs: usize, base: u32, pos_state: usize) {
        let mut offs = 0;
        while first_len > self.matches[offs] {
            offs += 2;
        }
        let mut len = first_len;
        loop {
            let dist = self.matches[offs + 1];
            let price = base
                + self.len_prices.price(pos_state, len)
                + self.distance_prices.price(len_to_pos_state(len), dist);
            self.offer(
                usize_from_u32(len),
                Candidate {
                    price,
                    len,
                    dist: dist + NUM_REPS,
                    extra: 0,
                },
            );
            if len == self.matches[offs] {
                offs += 2;
                if offs == num_pairs {
                    break;
                }
            }
            len += 1;
        }
    }
}

fn rep_lengths(data: &[u8], at: usize, reps: &Reps, num_avail: u32) -> (Reps, usize) {
    let mut lens = [0; usize_from_u32(NUM_REPS)];
    let mut longest = 0;
    for (rep_index, &rep) in reps.iter().enumerate() {
        let back = at - usize_from_u32(rep);
        if data[at] != data[back] || data[at + 1] != data[back + 1] {
            continue;
        }
        let len = common_len(data, at, back, 2, num_avail);
        lens[rep_index] = len;
        if len > lens[longest] {
            longest = rep_index;
        }
        if len == MATCH_LEN_MAX {
            break;
        }
    }
    (lens, longest)
}
