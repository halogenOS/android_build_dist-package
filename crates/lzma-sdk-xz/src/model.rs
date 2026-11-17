// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-or-later

use crate::length::LengthModel;
use crate::range_encoder::{PROB_INIT, Prob};

pub(crate) const NUM_REPS: u32 = 4;
pub(crate) const NUM_STATES: usize = 12;
const POS_STATES_MAX: usize = 1 << 4;
pub(crate) const LEN_TO_POS_STATES: usize = 4;
pub(crate) const POS_SLOT_BITS: u32 = 6;
pub(crate) const ALIGN_BITS: u32 = 4;
pub(crate) const ALIGN_TABLE_SIZE: usize = 1 << ALIGN_BITS;
pub(crate) const END_POS_MODEL_INDEX: u32 = 14;
pub(crate) const FULL_DISTANCES: usize = 1 << (END_POS_MODEL_INDEX >> 1);

pub(crate) const LC: u8 = 3;
pub(crate) const LP: u8 = 0;
pub(crate) const PB: u8 = 2;
pub(crate) const PB_MASK: u32 = (1 << PB) - 1;
const LP_MASK: u32 = (0x100 << LP) - (0x100 >> LC);
const LITERAL_CODER_SIZE: usize = 0x300;

pub(crate) const LIT_AFTER_MATCH: usize = 4;
pub(crate) const LIT_AFTER_REP: usize = 5;
pub(crate) const MATCH_AFTER_LIT: usize = 7;
pub(crate) const REP_AFTER_LIT: usize = 8;
pub(crate) const LITERAL_NEXT: [usize; NUM_STATES] = [0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 4, 5];
pub(crate) const MATCH_NEXT: [usize; NUM_STATES] = [7, 7, 7, 7, 7, 7, 7, 10, 10, 10, 10, 10];
pub(crate) const REP_NEXT: [usize; NUM_STATES] = [8, 8, 8, 8, 8, 8, 8, 11, 11, 11, 11, 11];
pub(crate) const SHORT_REP_NEXT: [usize; NUM_STATES] = [9, 9, 9, 9, 9, 9, 9, 11, 11, 11, 11, 11];

pub(crate) fn is_literal_state(state: usize) -> bool {
    state < 7
}

#[derive(Clone)]
pub(crate) struct Model {
    pub(crate) state: usize,
    pub(crate) reps: [u32; NUM_REPS as usize],
    pub(crate) pos_align: [Prob; ALIGN_TABLE_SIZE],
    pub(crate) is_rep: [Prob; NUM_STATES],
    pub(crate) is_rep_g0: [Prob; NUM_STATES],
    pub(crate) is_rep_g1: [Prob; NUM_STATES],
    pub(crate) is_rep_g2: [Prob; NUM_STATES],
    pub(crate) is_match: [[Prob; POS_STATES_MAX]; NUM_STATES],
    pub(crate) is_rep0_long: [[Prob; POS_STATES_MAX]; NUM_STATES],
    pub(crate) pos_slot: [[Prob; 1 << POS_SLOT_BITS]; LEN_TO_POS_STATES],
    pub(crate) pos_encoders: [Prob; FULL_DISTANCES],
    pub(crate) len: LengthModel,
    pub(crate) rep_len: LengthModel,
    pub(crate) literals: Vec<Prob>,
}

impl Model {
    pub(crate) fn new() -> Self {
        Self {
            state: 0,
            reps: [1; NUM_REPS as usize],
            pos_align: [PROB_INIT; ALIGN_TABLE_SIZE],
            is_rep: [PROB_INIT; NUM_STATES],
            is_rep_g0: [PROB_INIT; NUM_STATES],
            is_rep_g1: [PROB_INIT; NUM_STATES],
            is_rep_g2: [PROB_INIT; NUM_STATES],
            is_match: [[PROB_INIT; POS_STATES_MAX]; NUM_STATES],
            is_rep0_long: [[PROB_INIT; POS_STATES_MAX]; NUM_STATES],
            pos_slot: [[PROB_INIT; 1 << POS_SLOT_BITS]; LEN_TO_POS_STATES],
            pos_encoders: [PROB_INIT; FULL_DISTANCES],
            len: LengthModel::new(),
            rep_len: LengthModel::new(),
            literals: vec![PROB_INIT; LITERAL_CODER_SIZE << (LC + LP)],
        }
    }

    pub(crate) fn literal_coder(&self, position: u32, previous: u8) -> &[Prob] {
        let at = literal_coder_start(position, previous);
        &self.literals[at..at + LITERAL_CODER_SIZE]
    }

    pub(crate) fn literal_coder_mut(&mut self, position: u32, previous: u8) -> &mut [Prob] {
        let at = literal_coder_start(position, previous);
        &mut self.literals[at..at + LITERAL_CODER_SIZE]
    }
}

fn literal_coder_start(position: u32, previous: u8) -> usize {
    let context = ((position << 8) + u32::from(previous)) & LP_MASK;
    3 * (usize::try_from(context).expect("usize has at least 32 bits") << LC)
}

pub(crate) fn len_to_pos_state(len: u32) -> usize {
    usize::try_from((len - 2).min(3)).expect("a length state is below 4")
}

pub(crate) fn pos_slot(distance: u32) -> u32 {
    if distance < 2 {
        return distance;
    }
    let top = distance.ilog2();
    2 * top + ((distance >> (top - 1)) & 1)
}
