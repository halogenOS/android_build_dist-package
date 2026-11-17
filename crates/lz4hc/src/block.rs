// SPDX-FileCopyrightText: 2011-2020 Yann Collet
// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: BSD-2-Clause

use crate::Cursor;
use crate::match_finder::Match;
use crate::{LASTLITERALS, MFLIMIT, MINMATCH};

const ML_BITS: u32 = 4;
const ML_MASK: usize = (1 << ML_BITS) - 1;
const RUN_MASK: usize = (1 << (8 - ML_BITS)) - 1;
const LENGTH_BYTE_MAX: usize = 255;
const TOKEN_LEN: usize = 1;
const OFFSET_LEN: usize = 2;

pub(crate) struct BlockWriter {
    bytes: Vec<u8>,
    len: usize,
}

impl BlockWriter {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            bytes: vec![0; capacity],
            len: 0,
        }
    }

    pub(crate) fn write_fitting_sequence(
        &mut self,
        input: &[u8],
        cursor: &mut Cursor,
        found: Match,
    ) -> Result<(), Match> {
        let literals = cursor.at - cursor.anchor;
        let room = self.sequence_room();
        let after_token = self.len + TOKEN_LEN;
        let last_literals = TOKEN_LEN + LASTLITERALS;
        if after_token + literals / LENGTH_BYTE_MAX + literals + OFFSET_LEN + last_literals > room {
            return Err(found);
        }
        let after_offset = after_token + extra_length_bytes(literals) + literals + OFFSET_LEN;
        if after_offset + (found.len - MINMATCH) / LENGTH_BYTE_MAX + last_literals > room {
            return Err(found);
        }
        self.write_sequence(input, cursor, found);
        Ok(())
    }

    pub(crate) fn write_overflowing(
        &mut self,
        input: &[u8],
        cursor: &mut Cursor,
        unwritten: Match,
    ) {
        let literals = cursor.at - cursor.anchor;
        let literal_cost =
            TOKEN_LEN + (literals + LENGTH_BYTE_MAX - RUN_MASK) / LENGTH_BYTE_MAX + literals;
        let room = self.sequence_room();
        let Some(left_for_match) =
            room.checked_sub(self.len + literal_cost + OFFSET_LEN + TOKEN_LEN)
        else {
            return;
        };
        let len = unwritten
            .len
            .min(MINMATCH + ML_MASK - 1 + left_for_match * LENGTH_BYTE_MAX);
        if room + LASTLITERALS + len >= self.len + literal_cost + OFFSET_LEN + TOKEN_LEN + MFLIMIT {
            self.write_sequence(input, cursor, Match { len, ..unwritten });
        }
    }

    pub(crate) fn finish(mut self, input: &[u8], anchor: usize) -> (Vec<u8>, usize) {
        let capacity = self.bytes.len();
        let mut run = input.len() - anchor;
        if self.len + TOKEN_LEN + (run + LENGTH_BYTE_MAX - RUN_MASK) / LENGTH_BYTE_MAX + run
            > capacity
        {
            run = capacity - self.len - TOKEN_LEN;
            run -= (run + LENGTH_BYTE_MAX + 1 - RUN_MASK) / (LENGTH_BYTE_MAX + 1);
        }
        if run >= RUN_MASK {
            self.push(RUN_MASK << ML_BITS);
            self.push_length_bytes(run - RUN_MASK);
        } else {
            self.push(run << ML_BITS);
        }
        self.copy(&input[anchor..anchor + run]);
        self.bytes.truncate(self.len);
        (self.bytes, anchor + run)
    }

    fn sequence_room(&self) -> usize {
        self.bytes.len().saturating_sub(LASTLITERALS)
    }

    fn write_sequence(&mut self, input: &[u8], cursor: &mut Cursor, found: Match) {
        let literals = cursor.at - cursor.anchor;
        let token_at = self.len;
        self.len += TOKEN_LEN;
        let mut token = if literals >= RUN_MASK {
            self.push_length_bytes(literals - RUN_MASK);
            RUN_MASK << ML_BITS
        } else {
            literals << ML_BITS
        };
        self.copy(&input[cursor.anchor..cursor.at]);
        let offset = u16::try_from(found.offset).expect("an offset is at most LZ4_DISTANCE_MAX");
        self.copy(&offset.to_le_bytes());
        let match_len = found.len - MINMATCH;
        if match_len >= ML_MASK {
            token += ML_MASK;
            self.push_length_bytes(match_len - ML_MASK);
        } else {
            token += match_len;
        }
        self.bytes[token_at] = to_byte(token);
        cursor.at += found.len;
        cursor.anchor = cursor.at;
    }

    fn push_length_bytes(&mut self, mut rest: usize) {
        while rest >= LENGTH_BYTE_MAX {
            self.push(LENGTH_BYTE_MAX);
            rest -= LENGTH_BYTE_MAX;
        }
        self.push(rest);
    }

    fn push(&mut self, byte: usize) {
        self.bytes[self.len] = to_byte(byte);
        self.len += 1;
    }

    fn copy(&mut self, bytes: &[u8]) {
        self.bytes[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
    }
}

fn extra_length_bytes(literals: usize) -> usize {
    if literals >= RUN_MASK {
        (literals - RUN_MASK) / LENGTH_BYTE_MAX + 1
    } else {
        0
    }
}

fn to_byte(value: usize) -> u8 {
    u8::try_from(value).expect("a token and a length byte are below 256")
}
