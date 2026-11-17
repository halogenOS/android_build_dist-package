// SPDX-FileCopyrightText: 2011-2020 Yann Collet
// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: BSD-2-Clause

use crate::MINMATCH;

const DISTANCE_MAX: u32 = 65_535;
const HASH_LOG: u32 = 15;
const HASH_MULTIPLIER: u32 = 2_654_435_761;
const CHAIN_TABLE_LEN: usize = 1 << 16;
const MAX_ATTEMPTS: u32 = 256;
const FIRST_INDEX: u32 = 65_536;

#[derive(Clone, Copy)]
pub(crate) struct Match {
    pub(crate) len: usize,
    pub(crate) offset: u32,
    pub(crate) back: usize,
}

impl Match {
    pub(crate) const NONE: Self = Self {
        len: 0,
        offset: 0,
        back: 0,
    };
}

#[derive(Clone, Copy, PartialEq)]
enum Repeat {
    Untested,
    Not,
    Confirmed,
}

pub(crate) struct MatchFinder<'a> {
    input: &'a [u8],
    hash_table: Vec<u32>,
    chain_table: Vec<u16>,
    next_to_update: u32,
}

impl<'a> MatchFinder<'a> {
    pub(crate) fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            hash_table: vec![0; 1 << HASH_LOG],
            chain_table: vec![0; CHAIN_TABLE_LEN],
            next_to_update: FIRST_INDEX,
        }
    }

    pub(crate) fn find_wider_match(
        &mut self,
        at: usize,
        low: usize,
        high: usize,
        mut longest: usize,
    ) -> Match {
        let at_index = index_of(at);
        let lowest_index = if FIRST_INDEX + DISTANCE_MAX + 1 > at_index {
            FIRST_INDEX
        } else {
            at_index - DISTANCE_MAX
        };
        let look_back = at - low;
        let pattern = self.read32(at);
        let mut attempts = MAX_ATTEMPTS;
        let mut repeat = Repeat::Untested;
        let mut source_pattern_len = 0;
        let mut found = Match {
            len: longest,
            ..Match::NONE
        };
        self.insert(at);
        let mut match_index = self.hash_table[hash_of(pattern)];
        while match_index >= lowest_index && attempts > 0 {
            attempts -= 1;
            let match_at = position_of(match_index);
            if self.read16(low + longest - 1) == self.read16(match_at + longest - 1 - look_back)
                && self.read32(match_at) == pattern
            {
                let back = if look_back > 0 {
                    self.count_back(at, match_at, low)
                } else {
                    0
                };
                let len = MINMATCH + self.count(at + MINMATCH, match_at + MINMATCH, high) + back;
                if len > longest {
                    longest = len;
                    found = Match {
                        len,
                        offset: at_index.wrapping_sub(match_index),
                        back,
                    };
                }
            }

            if self.read_chain(match_index) == 1 {
                let candidate_index = match_index - 1;
                if repeat == Repeat::Untested {
                    repeat = if is_repeated_pattern(pattern) {
                        source_pattern_len =
                            self.count_pattern(at + MINMATCH, high, pattern) + MINMATCH;
                        Repeat::Confirmed
                    } else {
                        Repeat::Not
                    };
                }
                if repeat == Repeat::Confirmed && candidate_index >= lowest_index {
                    let candidate_at = position_of(candidate_index);
                    if self.read32(candidate_at) == pattern {
                        let forward_len =
                            self.count_pattern(candidate_at + MINMATCH, high, pattern) + MINMATCH;
                        let reverse_len = self.reverse_count_pattern(candidate_at, pattern);
                        let back_len = candidate_index
                            - (candidate_index - to_u32(reverse_len)).max(lowest_index);
                        let segment_len = to_usize(back_len) + forward_len;
                        if segment_len >= source_pattern_len && forward_len <= source_pattern_len {
                            match_index =
                                candidate_index + to_u32(forward_len) - to_u32(source_pattern_len);
                        } else {
                            match_index = candidate_index - back_len;
                            if look_back == 0 {
                                let max_len = segment_len.min(source_pattern_len);
                                if longest < max_len {
                                    if at_index.wrapping_sub(match_index) > DISTANCE_MAX {
                                        break;
                                    }
                                    longest = max_len;
                                    found = Match {
                                        len: max_len,
                                        offset: at_index.wrapping_sub(match_index),
                                        back: 0,
                                    };
                                }
                                let to_next_pattern = self.read_chain(match_index);
                                if to_next_pattern > match_index {
                                    break;
                                }
                                match_index -= to_next_pattern;
                            }
                        }
                        continue;
                    }
                }
            }
            match_index -= self.read_chain(match_index);
        }
        found
    }

    fn insert(&mut self, at: usize) {
        let target = index_of(at);
        for index in self.next_to_update..target {
            let slot = hash_of(self.read32(position_of(index)));
            let delta = index.wrapping_sub(self.hash_table[slot]).min(DISTANCE_MAX);
            self.chain_table[chain_slot_of(index)] =
                u16::try_from(delta).expect("the delta is at most DISTANCE_MAX");
            self.hash_table[slot] = index;
        }
        self.next_to_update = target;
    }

    fn read_chain(&self, index: u32) -> u32 {
        u32::from(self.chain_table[chain_slot_of(index)])
    }

    fn count(&self, at: usize, match_at: usize, limit: usize) -> usize {
        self.input[at..limit]
            .iter()
            .zip(&self.input[match_at..])
            .take_while(|(byte, match_byte)| byte == match_byte)
            .count()
    }

    fn count_back(&self, at: usize, match_at: usize, low: usize) -> usize {
        self.input[low..at]
            .iter()
            .rev()
            .zip(self.input[..match_at].iter().rev())
            .take_while(|(byte, match_byte)| byte == match_byte)
            .count()
    }

    fn count_pattern(&self, at: usize, limit: usize, pattern: u32) -> usize {
        self.input[at..limit]
            .iter()
            .zip(pattern.to_le_bytes().iter().cycle())
            .take_while(|(byte, pattern_byte)| byte == pattern_byte)
            .count()
    }

    fn reverse_count_pattern(&self, at: usize, pattern: u32) -> usize {
        self.input[..at]
            .iter()
            .rev()
            .zip(pattern.to_le_bytes().iter().rev().cycle())
            .take_while(|(byte, pattern_byte)| byte == pattern_byte)
            .count()
    }

    fn read16(&self, at: usize) -> u16 {
        u16::from_le_bytes([self.input[at], self.input[at + 1]])
    }

    fn read32(&self, at: usize) -> u32 {
        let bytes = &self.input[at..at + 4];
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
    }
}

fn hash_of(bytes: u32) -> usize {
    to_usize(bytes.wrapping_mul(HASH_MULTIPLIER) >> (32 - HASH_LOG))
}

fn is_repeated_pattern(pattern: u32) -> bool {
    (pattern & 0xFFFF) == (pattern >> 16) && (pattern & 0xFF) == (pattern >> 24)
}

fn chain_slot_of(index: u32) -> usize {
    to_usize(index) % CHAIN_TABLE_LEN
}

fn index_of(at: usize) -> u32 {
    FIRST_INDEX + to_u32(at)
}

fn position_of(index: u32) -> usize {
    to_usize(index - FIRST_INDEX)
}

fn to_u32(value: usize) -> u32 {
    u32::try_from(value).expect("positions of the input fit 32 bits")
}

fn to_usize(value: u32) -> usize {
    usize::try_from(value).expect("usize has at least 32 bits")
}
