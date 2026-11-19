// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

mod position;
mod prices;
mod start;

use byte_io::usize_from_u32;

use crate::encoder::{FAST_BYTES, LzmaEncoder, MARK_LIT, NUM_OPTS};
use crate::model::{
    LITERAL_NEXT, MATCH_AFTER_LIT, MATCH_NEXT, NUM_REPS, REP_AFTER_LIT, REP_NEXT, SHORT_REP_NEXT,
};
use crate::price::INFINITY_PRICE;

type Reps = [u32; usize_from_u32(NUM_REPS)];

#[derive(Clone, Copy)]
struct Candidate {
    price: u32,
    len: u32,
    dist: u32,
    extra: u32,
}

impl Candidate {
    fn literal(price: u32) -> Self {
        Self {
            price,
            len: 1,
            dist: MARK_LIT,
            extra: 0,
        }
    }

    fn short_rep(price: u32) -> Self {
        Self {
            price,
            len: 1,
            dist: 0,
            extra: 0,
        }
    }
}

enum Start {
    Step(u32),
    Search { last: u32, reps: Reps },
}

impl LzmaEncoder<'_> {
    pub(crate) fn get_optimum(&mut self, mut position: u32) -> u32 {
        self.opt_cur = 0;
        self.opt_end = 0;
        let (mut last, mut reps) = match self.start_search(position) {
            Start::Step(len) => return len,
            Start::Search { last, reps } => (last, reps),
        };

        let mut cur = 0;
        loop {
            cur += 1;
            if cur == usize_from_u32(last) {
                break;
            }
            if cur >= NUM_OPTS - 64 {
                cur = self.cheapest_from(cur, last);
                break;
            }
            let (new_len, num_pairs) = self.read_match_distances();
            if new_len >= FAST_BYTES {
                self.num_pairs = num_pairs;
                self.longest_match_len = new_len;
                break;
            }
            position += 1;
            reps = self.arrive(cur, reps);
            last = self.extend_from(cur, position, new_len, num_pairs, last);
        }

        for opt in &mut self.opt[1..=usize_from_u32(last)] {
            opt.price = INFINITY_PRICE;
        }
        self.backward(cur)
    }

    fn offer(&mut self, at: usize, candidate: Candidate) {
        if candidate.price < self.opt[at].price {
            self.record(at, candidate);
        }
    }

    fn record(&mut self, at: usize, candidate: Candidate) {
        let opt = &mut self.opt[at];
        opt.price = candidate.price;
        opt.len = candidate.len;
        opt.dist = candidate.dist;
        opt.extra = candidate.extra;
    }

    fn cheapest_from(&mut self, cur: usize, last: u32) -> usize {
        let mut best = cur;
        let mut best_price = self.opt[cur].price;
        for at in cur + 1..=usize_from_u32(last) {
            if best_price >= self.opt[at].price {
                best_price = self.opt[at].price;
                best = at;
            }
        }
        if best != cur {
            self.skip(u32::try_from(best - cur).expect("below kNumOpts"));
        }
        best
    }

    fn arrive(&mut self, cur: usize, reps: Reps) -> Reps {
        let step = self.opt[cur];
        let mut prev = cur - usize_from_u32(step.len);
        let (state, reps) = if step.len == 1 {
            let prev_state = self.opt[prev].state;
            let state = if step.dist == 0 {
                SHORT_REP_NEXT[prev_state]
            } else {
                LITERAL_NEXT[prev_state]
            };
            (state, reps)
        } else {
            let dist = step.dist;
            let state = if step.extra != 0 {
                prev -= usize_from_u32(step.extra);
                if step.extra == 1 && dist >= NUM_REPS {
                    MATCH_AFTER_LIT
                } else {
                    REP_AFTER_LIT
                }
            } else if dist < NUM_REPS {
                REP_NEXT[self.opt[prev].state]
            } else {
                MATCH_NEXT[self.opt[prev].state]
            };
            let prev_reps = self.opt[prev].reps;
            let reps = match dist {
                0 => prev_reps,
                1 => [prev_reps[1], prev_reps[0], prev_reps[2], prev_reps[3]],
                2 | 3 => [
                    prev_reps[usize_from_u32(dist)],
                    prev_reps[0],
                    prev_reps[1],
                    prev_reps[usize_from_u32(dist ^ 1)],
                ],
                _ => [
                    dist - NUM_REPS + 1,
                    prev_reps[0],
                    prev_reps[1],
                    prev_reps[2],
                ],
            };
            (state, reps)
        };
        self.opt[cur].state = state;
        self.opt[cur].reps = reps;
        reps
    }

    fn backward(&mut self, mut cur: usize) -> u32 {
        let mut wr = cur + 1;
        self.opt_end = wr;
        loop {
            let mut dist = self.opt[cur].dist;
            let mut len = self.opt[cur].len;
            let extra = self.opt[cur].extra;
            cur -= usize_from_u32(len);
            if extra != 0 {
                wr -= 1;
                self.opt[wr].len = len;
                cur -= usize_from_u32(extra);
                len = extra;
                if extra == 1 {
                    self.opt[wr].dist = dist;
                    dist = MARK_LIT;
                } else {
                    self.opt[wr].dist = 0;
                    len -= 1;
                    wr -= 1;
                    self.opt[wr].dist = MARK_LIT;
                    self.opt[wr].len = 1;
                }
            }
            if cur == 0 {
                self.back_res = dist;
                self.opt_cur = wr;
                return len;
            }
            wr -= 1;
            self.opt[wr].dist = dist;
            self.opt[wr].len = len;
        }
    }
}

fn common_len(data: &[u8], at: usize, back: usize, from: u32, limit: u32) -> u32 {
    (from..limit)
        .find(|&len| data[at + usize_from_u32(len)] != data[back + usize_from_u32(len)])
        .unwrap_or(limit)
}
