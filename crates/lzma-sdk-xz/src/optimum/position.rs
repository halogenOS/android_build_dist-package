// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use byte_io::usize_from_u32;

use super::prices::{literal_step_price, pure_rep_price, rep0_price, short_rep_price};
use super::{Candidate, Reps, common_len};

use crate::encoder::{FAST_BYTES, LzmaEncoder, NUM_OPTS};
use crate::model::{
    LIT_AFTER_MATCH, LIT_AFTER_REP, LITERAL_NEXT, MATCH_NEXT, NUM_REPS, PB_MASK, REP_NEXT,
    is_literal_state, len_to_pos_state,
};
use crate::price::{INFINITY_PRICE, matched_literal_price, price_0, price_1};

struct PricingOrigin<'a> {
    data: &'a [u8],
    cur: u32,
    position: u32,
    at: usize,
    state: usize,
    pos_state: usize,
    reps: Reps,
    match_price: u32,
    rep_match_price: u32,
    num_avail_full: u32,
}

impl PricingOrigin<'_> {
    fn cur_byte(&self) -> u8 {
        self.data[self.at]
    }

    fn match_byte(&self) -> u8 {
        self.data[self.at - usize_from_u32(self.reps[0])]
    }
}

struct NextLiteral {
    price: u32,
    is_cheapest: bool,
}

struct MatchBeforeLiteral {
    len: u32,
    back: usize,
    dist: u32,
    price: u32,
    state: usize,
    literal_state: usize,
}

impl LzmaEncoder<'_> {
    pub(super) fn extend_from(
        &mut self,
        cur: usize,
        position: u32,
        new_len: u32,
        num_pairs: usize,
        last: u32,
    ) -> u32 {
        let step = self.opt[cur];
        let pos_state = usize_from_u32(position & PB_MASK);
        let is_match = self.model.is_match[step.state][pos_state];
        let match_price = step.price + price_1(is_match);
        let origin = PricingOrigin {
            data: self.finder.data(),
            cur: u32::try_from(cur).expect("below kNumOpts"),
            position,
            at: self.finder.position() - 1,
            state: step.state,
            pos_state,
            reps: step.reps,
            match_price,
            rep_match_price: match_price + price_1(self.model.is_rep[step.state]),
            num_avail_full: self
                .num_avail
                .min(u32::try_from(NUM_OPTS - 1 - cur).expect("below kNumOpts")),
        };

        let literal = self.offer_next_literal(&origin, step.price + price_0(is_match));
        self.offer_next_short_rep(&origin);
        if origin.num_avail_full < 2 {
            return last;
        }
        let num_avail = origin.num_avail_full.min(FAST_BYTES);

        let mut farthest = last;
        if let Some(literal) = literal
            && !literal.is_cheapest
        {
            farthest = farthest.max(self.offer_literal_then_rep0(&origin, literal.price));
        }
        let (rep_farthest, start_len) = self.offer_reps(&origin, num_avail);
        farthest = farthest.max(rep_farthest);
        let (new_len, num_pairs) = self.clamp_matches(new_len, num_pairs, num_avail);
        if new_len >= start_len {
            farthest = farthest.max(origin.cur + new_len);
            farthest = farthest.max(self.offer_matches_from(&origin, start_len, num_pairs));
        }
        farthest
    }

    fn offer_next_literal(&mut self, origin: &PricingOrigin<'_>, base: u32) -> Option<NextLiteral> {
        let next_at = usize_from_u32(origin.cur) + 1;
        let next_price = self.opt[next_at].price;
        let repeats = origin.match_byte() == origin.cur_byte();
        if (next_price < INFINITY_PRICE && repeats) || base > next_price {
            return None;
        }
        let price = base
            + literal_step_price(
                &self.model,
                origin.state,
                origin.position,
                origin.data[origin.at - 1],
                origin.cur_byte(),
                origin.match_byte(),
            );
        self.offer(next_at, Candidate::literal(price));
        Some(NextLiteral {
            price,
            is_cheapest: price < next_price,
        })
    }

    fn offer_next_short_rep(&mut self, origin: &PricingOrigin<'_>) {
        let next_at = usize_from_u32(origin.cur) + 1;
        let next = self.opt[next_at];
        if is_literal_state(origin.state)
            && origin.match_byte() == origin.cur_byte()
            && origin.rep_match_price < next.price
            && (next.len < 2 || next.dist != 0)
        {
            let price = origin.rep_match_price
                + short_rep_price(&self.model, origin.state, origin.pos_state);
            self.offer(next_at, Candidate::short_rep(price));
        }
    }

    fn offer_literal_then_rep0(&mut self, origin: &PricingOrigin<'_>, literal_price: u32) -> u32 {
        let (data, at) = (origin.data, origin.at);
        let back = at - usize_from_u32(origin.reps[0]);
        if origin.match_byte() == origin.cur_byte()
            || origin.num_avail_full <= 2
            || data[at + 1] != data[back + 1]
            || data[at + 2] != data[back + 2]
        {
            return 0;
        }
        let limit = (FAST_BYTES + 1).min(origin.num_avail_full);
        let len = common_len(data, at, back, 3, limit);
        let state = LITERAL_NEXT[origin.state];
        let pos_state = usize_from_u32((origin.position + 1) & PB_MASK);
        let rep_len = len - 1;
        let price = literal_price
            + rep0_price(&self.model, state, pos_state)
            + self.rep_len_prices.price(pos_state, rep_len);
        self.offer(
            usize_from_u32(origin.cur + len),
            Candidate {
                price,
                len: rep_len,
                dist: 0,
                extra: 1,
            },
        );
        origin.cur + len
    }

    fn offer_reps(&mut self, origin: &PricingOrigin<'_>, num_avail: u32) -> (u32, u32) {
        let (data, at) = (origin.data, origin.at);
        let mut farthest = 0;
        let mut start_len = 2;
        for (rep_index, &rep) in origin.reps.iter().enumerate() {
            let back = at - usize_from_u32(rep);
            if data[at] != data[back] || data[at + 1] != data[back + 1] {
                continue;
            }
            let len = common_len(data, at, back, 2, num_avail);
            farthest = farthest.max(origin.cur + len);
            let dist = u32::try_from(rep_index).expect("below 4");
            let base = origin.rep_match_price
                + pure_rep_price(&self.model, rep_index, origin.state, origin.pos_state);
            for shorter in (2..=len).rev() {
                self.offer(
                    usize_from_u32(origin.cur + shorter),
                    Candidate {
                        price: base + self.rep_len_prices.price(origin.pos_state, shorter),
                        len: shorter,
                        dist,
                        extra: 0,
                    },
                );
            }
            if rep_index == 0 {
                start_len = len + 1;
            }
            let rep = MatchBeforeLiteral {
                len,
                back,
                dist,
                price: base + self.rep_len_prices.price(origin.pos_state, len),
                state: REP_NEXT[origin.state],
                literal_state: LIT_AFTER_REP,
            };
            farthest = farthest.max(self.offer_match_then_literal_then_rep0(origin, &rep));
        }
        (farthest, start_len)
    }

    fn clamp_matches(&mut self, new_len: u32, num_pairs: usize, num_avail: u32) -> (u32, usize) {
        if new_len <= num_avail {
            return (new_len, num_pairs);
        }
        let mut pairs = 0;
        while num_avail > self.matches[pairs] {
            pairs += 2;
        }
        self.matches[pairs] = num_avail;
        (num_avail, pairs + 2)
    }

    fn offer_matches_from(
        &mut self,
        origin: &PricingOrigin<'_>,
        start_len: u32,
        num_pairs: usize,
    ) -> u32 {
        let normal_match_price = origin.match_price + price_0(self.model.is_rep[origin.state]);
        let mut farthest = 0;
        let mut offs = 0;
        while start_len > self.matches[offs] {
            offs += 2;
        }
        let mut len = start_len;
        loop {
            let distance = self.matches[offs + 1];
            let price = normal_match_price
                + self.len_prices.price(origin.pos_state, len)
                + self.distance_prices.price(len_to_pos_state(len), distance);
            self.offer(
                usize_from_u32(origin.cur + len),
                Candidate {
                    price,
                    len,
                    dist: distance + NUM_REPS,
                    extra: 0,
                },
            );
            if len == self.matches[offs] {
                let longest = MatchBeforeLiteral {
                    len,
                    back: origin.at - usize_from_u32(distance) - 1,
                    dist: distance + NUM_REPS,
                    price,
                    state: MATCH_NEXT[origin.state],
                    literal_state: LIT_AFTER_MATCH,
                };
                farthest = farthest.max(self.offer_match_then_literal_then_rep0(origin, &longest));
                offs += 2;
                if offs == num_pairs {
                    break;
                }
            }
            len += 1;
        }
        farthest
    }

    fn offer_match_then_literal_then_rep0(
        &mut self,
        origin: &PricingOrigin<'_>,
        first: &MatchBeforeLiteral,
    ) -> u32 {
        let (data, at, back, len) = (origin.data, origin.at, first.back, first.len);
        let limit = (len + 1 + FAST_BYTES).min(origin.num_avail_full);
        let checked = len + 3;
        if checked > limit
            || data[at + usize_from_u32(checked) - 2] != data[back + usize_from_u32(checked) - 2]
            || data[at + usize_from_u32(checked) - 1] != data[back + usize_from_u32(checked) - 1]
        {
            return 0;
        }
        let rep_len = common_len(data, at, back, checked, limit) - len - 1;

        let literal_pos_state = usize_from_u32((origin.position + len) & PB_MASK);
        let probs = self
            .model
            .literal_coder(origin.position + len, data[at + usize_from_u32(len) - 1]);
        let pos_state = usize_from_u32((origin.position + len + 1) & PB_MASK);
        let price = first.price
            + price_0(self.model.is_match[first.state][literal_pos_state])
            + matched_literal_price(
                probs,
                data[at + usize_from_u32(len)],
                data[back + usize_from_u32(len)],
            )
            + rep0_price(&self.model, first.literal_state, pos_state)
            + self.rep_len_prices.price(pos_state, rep_len);
        let reach = origin.cur + len + 1 + rep_len;
        self.offer(
            usize_from_u32(reach),
            Candidate {
                price,
                len: rep_len,
                dist: first.dist,
                extra: len + 1,
            },
        );
        reach
    }
}
