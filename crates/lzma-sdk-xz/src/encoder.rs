// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use byte_io::{to_len, usize_from_u32};

use crate::distance_prices::DistancePrices;
use crate::length::{LengthPrices, MATCH_LEN_MAX, MATCH_LEN_MIN};
use crate::match_finder::MatchFinder;
use crate::model::{
    ALIGN_BITS, FULL_DISTANCES, LITERAL_NEXT, MATCH_NEXT, Model, NUM_REPS, PB, PB_MASK,
    POS_SLOT_BITS, REP_NEXT, SHORT_REP_NEXT, is_literal_state, len_to_pos_state, pos_slot,
};
use crate::price::INFINITY_PRICE;
use crate::range_encoder::RangeEncoder;

pub(crate) const FAST_BYTES: u32 = 32;
pub(crate) const NUM_OPTS: usize = 1 << 11;
pub(crate) const MARK_LIT: u32 = u32::MAX;
const CUT_VALUE: u32 = 16 + (FAST_BYTES >> 1);
const PACK_RESERVE: usize = NUM_OPTS * 8;
const REP_LEN_COUNT: i32 = 64;
const NUM_POS_STATES: usize = 1 << PB;
const START_POS_MODEL_INDEX: u32 = 4;

#[derive(Clone, Copy)]
pub(crate) struct Optimal {
    pub(crate) price: u32,
    pub(crate) state: usize,
    pub(crate) extra: u32,
    pub(crate) len: u32,
    pub(crate) dist: u32,
    pub(crate) reps: [u32; usize_from_u32(NUM_REPS)],
}

pub(crate) struct CodedChunk {
    pub(crate) packed: Vec<u8>,
    pub(crate) unpacked_len: u32,
    pub(crate) overflowed: bool,
}

pub(crate) struct LzmaEncoder<'a> {
    pub(crate) finder: MatchFinder<'a>,
    pub(crate) model: Model,
    saved: Model,
    pub(crate) rc: RangeEncoder,
    pub(crate) opt: Vec<Optimal>,
    pub(crate) opt_cur: usize,
    pub(crate) opt_end: usize,
    pub(crate) longest_match_len: u32,
    pub(crate) num_pairs: usize,
    pub(crate) num_avail: u32,
    pub(crate) additional_offset: u32,
    pub(crate) back_res: u32,
    pub(crate) matches: [u32; usize_from_u32(MATCH_LEN_MAX) * 2 + 2],
    pub(crate) distance_prices: DistancePrices,
    pub(crate) len_prices: LengthPrices,
    pub(crate) rep_len_prices: LengthPrices,
    match_price_count: u32,
    rep_len_counter: i32,
    now_pos: u64,
}

impl<'a> LzmaEncoder<'a> {
    pub(crate) fn new(data: &'a [u8], dict_size: u32) -> Self {
        Self {
            finder: MatchFinder::new(data, dict_size, FAST_BYTES, CUT_VALUE),
            model: Model::new(),
            saved: Model::new(),
            rc: RangeEncoder::new(),
            opt: vec![
                Optimal {
                    price: INFINITY_PRICE,
                    state: 0,
                    extra: 0,
                    len: 0,
                    dist: 0,
                    reps: [0; usize_from_u32(NUM_REPS)],
                };
                NUM_OPTS
            ],
            opt_cur: 0,
            opt_end: 0,
            longest_match_len: 0,
            num_pairs: 0,
            num_avail: 0,
            additional_offset: 0,
            back_res: 0,
            matches: [0; usize_from_u32(MATCH_LEN_MAX) * 2 + 2],
            distance_prices: DistancePrices::new(dict_size),
            len_prices: LengthPrices::new(FAST_BYTES),
            rep_len_prices: LengthPrices::new(FAST_BYTES),
            match_price_count: 0,
            rep_len_counter: REP_LEN_COUNT,
            now_pos: 0,
        }
    }

    pub(crate) fn save_state(&mut self) {
        self.saved.clone_from(&self.model);
    }

    pub(crate) fn restore_state(&mut self) {
        self.model.clone_from(&self.saved);
    }

    pub(crate) fn coded_end(&self) -> usize {
        self.finder.position() - usize_from_u32(self.additional_offset)
    }

    pub(crate) fn code_chunk(
        &mut self,
        re_init: bool,
        capacity: usize,
        pack_size_wanted: u32,
        unpack_size_max: u32,
    ) -> CodedChunk {
        if re_init {
            self.init();
        }
        self.init_prices();
        self.rc = RangeEncoder::new();
        let start = self.now_pos;
        self.code_block(pack_size_wanted, unpack_size_max);
        let packed = std::mem::replace(&mut self.rc, RangeEncoder::new()).finish();
        CodedChunk {
            overflowed: packed.len() > capacity,
            packed,
            unpacked_len: u32::try_from(self.now_pos - start).expect("a chunk is below 4 GiB"),
        }
    }

    fn init(&mut self) {
        self.model = Model::new();
        self.opt_end = 0;
        self.opt_cur = 0;
        for opt in &mut self.opt {
            opt.price = INFINITY_PRICE;
        }
        self.additional_offset = 0;
    }

    fn init_prices(&mut self) {
        self.distance_prices.fill_distances(&self.model);
        self.match_price_count = 0;
        self.distance_prices.fill_align(&self.model);
        self.rep_len_counter = REP_LEN_COUNT;
        self.len_prices.update(NUM_POS_STATES, &self.model.len);
        self.rep_len_prices
            .update(NUM_POS_STATES, &self.model.rep_len);
    }

    fn code_block(&mut self, max_pack_size: u32, max_unpack_size: u32) {
        let data = self.finder.data();
        let start_pos = low_32_bits(self.now_pos);
        let mut now_pos = start_pos;

        if self.now_pos == 0 {
            if self.finder.available() == 0 {
                return;
            }
            let _first_matches = self.read_match_distances();
            self.rc.encode_bit(&mut self.model.is_match[0][0], 0);
            let byte = data[self.coded_end()];
            self.rc
                .encode_tree(&mut self.model.literals, 8, u32::from(byte));
            self.additional_offset -= 1;
            now_pos += 1;
        }

        if self.finder.available() != 0 {
            loop {
                let len = if self.opt_end == self.opt_cur {
                    self.get_optimum(now_pos)
                } else {
                    let opt = self.opt[self.opt_cur];
                    self.back_res = opt.dist;
                    self.opt_cur += 1;
                    opt.len
                };
                self.encode_step(now_pos, len);
                now_pos += len;
                self.additional_offset -= len;

                if self.additional_offset == 0 {
                    if self.match_price_count >= 64 {
                        self.distance_prices.fill_align(&self.model);
                        self.distance_prices.fill_distances(&self.model);
                        self.match_price_count = 0;
                        self.len_prices.update(NUM_POS_STATES, &self.model.len);
                    }
                    if self.rep_len_counter <= 0 {
                        self.rep_len_counter = REP_LEN_COUNT;
                        self.rep_len_prices
                            .update(NUM_POS_STATES, &self.model.rep_len);
                    }
                    if self.finder.available() == 0 {
                        break;
                    }
                    let processed = now_pos - start_pos;
                    if u64::from(processed) + to_len(NUM_OPTS) + 300 >= u64::from(max_unpack_size)
                        || self.rc.processed() + to_len(PACK_RESERVE) >= u64::from(max_pack_size)
                    {
                        break;
                    }
                }
            }
        }
        self.now_pos += u64::from(now_pos - start_pos);
    }

    fn encode_step(&mut self, now_pos: u32, len: u32) {
        let data = self.finder.data();
        let pos_state = usize_from_u32(now_pos & PB_MASK);
        let state = self.model.state;
        let dist = self.back_res;
        let model = &mut self.model;
        let rc = &mut self.rc;

        if dist == MARK_LIT {
            rc.encode_bit(&mut model.is_match[state][pos_state], 0);
            let at = self.finder.position() - usize_from_u32(self.additional_offset);
            let byte = data[at];
            let match_byte = data[at - usize_from_u32(model.reps[0])];
            model.state = LITERAL_NEXT[state];
            let probs = model.literal_coder_mut(now_pos, data[at - 1]);
            if is_literal_state(state) {
                rc.encode_tree(probs, 8, u32::from(byte));
            } else {
                rc.encode_matched_literal(probs, byte, match_byte);
            }
            return;
        }

        rc.encode_bit(&mut model.is_match[state][pos_state], 1);
        if dist < NUM_REPS {
            rc.encode_bit(&mut model.is_rep[state], 1);
            if dist == 0 {
                rc.encode_bit(&mut model.is_rep_g0[state], 0);
                rc.encode_bit(
                    &mut model.is_rep0_long[state][pos_state],
                    u32::from(len != 1),
                );
                if len == 1 {
                    model.state = SHORT_REP_NEXT[state];
                }
            } else {
                rc.encode_bit(&mut model.is_rep_g0[state], 1);
                let distance = if dist == 1 {
                    rc.encode_bit(&mut model.is_rep_g1[state], 0);
                    model.reps[1]
                } else {
                    rc.encode_bit(&mut model.is_rep_g1[state], 1);
                    let distance = if dist == 2 {
                        rc.encode_bit(&mut model.is_rep_g2[state], 0);
                        model.reps[2]
                    } else {
                        rc.encode_bit(&mut model.is_rep_g2[state], 1);
                        let distance = model.reps[3];
                        model.reps[3] = model.reps[2];
                        distance
                    };
                    model.reps[2] = model.reps[1];
                    distance
                };
                model.reps[1] = model.reps[0];
                model.reps[0] = distance;
            }
            if len != 1 {
                model.rep_len.encode(rc, len - MATCH_LEN_MIN, pos_state);
                self.rep_len_counter -= 1;
                model.state = REP_NEXT[model.state];
            }
            return;
        }

        rc.encode_bit(&mut model.is_rep[state], 0);
        model.state = MATCH_NEXT[state];
        model.len.encode(rc, len - MATCH_LEN_MIN, pos_state);
        let distance = dist - NUM_REPS;
        model.reps = [distance + 1, model.reps[0], model.reps[1], model.reps[2]];
        self.match_price_count += 1;

        let slot = pos_slot(distance);
        rc.encode_tree(
            &mut model.pos_slot[len_to_pos_state(len)],
            POS_SLOT_BITS,
            slot,
        );
        if distance >= START_POS_MODEL_INDEX {
            let footer_bits = (slot >> 1) - 1;
            if usize_from_u32(distance) < FULL_DISTANCES {
                let base = usize_from_u32((2 | (slot & 1)) << footer_bits);
                rc.encode_reverse_tree(&mut model.pos_encoders[base..], footer_bits, distance);
            } else {
                rc.encode_direct_bits(distance >> ALIGN_BITS, footer_bits - ALIGN_BITS);
                rc.encode_reverse_tree(&mut model.pos_align, ALIGN_BITS, distance);
            }
        }
    }

    pub(crate) fn read_match_distances(&mut self) -> (u32, usize) {
        self.additional_offset += 1;
        self.num_avail = self.finder.available();
        let num_pairs = self.finder.find_matches(&mut self.matches);
        if num_pairs == 0 {
            return (0, 0);
        }
        let len = self.matches[num_pairs - 2];
        if len != FAST_BYTES {
            return (len, num_pairs);
        }
        let data = self.finder.data();
        let limit = self.num_avail.min(MATCH_LEN_MAX);
        let at = self.finder.position() - 1;
        let back = at - usize_from_u32(self.matches[num_pairs - 1]) - 1;
        let longest = (len..limit)
            .find(|&extra| data[at + usize_from_u32(extra)] != data[back + usize_from_u32(extra)])
            .unwrap_or(limit);
        (longest, num_pairs)
    }

    pub(crate) fn skip(&mut self, num: u32) {
        self.additional_offset += num;
        self.finder.skip(num);
    }
}

fn low_32_bits(value: u64) -> u32 {
    u32::try_from(value & u64::from(u32::MAX)).expect("masked to 32 bits")
}
