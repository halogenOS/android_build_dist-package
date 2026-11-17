// SPDX-FileCopyrightText: 1995-2026 Jean-loup Gailly and Mark Adler
// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: Zlib
// Altered from deflate.c and trees.c of zlib 1.3.2: ported to Rust for the settings of signapk.

use crate::Level;
use crate::block::{BlockEnd, BlockWriter};
use crate::level::LazyLimits;
use crate::tables::{MAX_MATCH, MEM_LEVEL, MIN_MATCH, WINDOW_BITS};

const W_SIZE: usize = 1 << WINDOW_BITS;
const W_MASK: usize = W_SIZE - 1;
const WINDOW_SIZE: usize = 2 * W_SIZE;
const HASH_BITS: usize = MEM_LEVEL + 7;
const HASH_SIZE: usize = 1 << HASH_BITS;
const HASH_MASK: usize = HASH_SIZE - 1;
const HASH_SHIFT: usize = HASH_BITS.div_ceil(MIN_MATCH);
const MIN_LOOKAHEAD: usize = MAX_MATCH + MIN_MATCH + 1;
const MAX_DIST: usize = W_SIZE - MIN_LOOKAHEAD;
const END_OF_CHAIN: usize = 0;
const TOO_FAR: usize = 4096;

type WindowPosition = u16;

fn to_window_position(position: usize) -> WindowPosition {
    WindowPosition::try_from(position).expect("a position in the window is below 64 KiB")
}

#[derive(Clone, Copy)]
struct Match {
    start: usize,
    length: usize,
}

pub(crate) struct Deflater<'a> {
    input: &'a [u8],
    limits: LazyLimits,
    window: Vec<u8>,
    prev: Vec<WindowPosition>,
    head: Vec<WindowPosition>,
    running_hash: usize,
    position: usize,
    block_start: Option<usize>,
    lookahead: usize,
    current: Match,
    previous: Match,
    match_available: bool,
    block: BlockWriter,
}

impl<'a> Deflater<'a> {
    pub(crate) fn new(input: &'a [u8], level: Level) -> Self {
        let none = Match {
            start: 0,
            length: MIN_MATCH - 1,
        };
        Self {
            input,
            limits: level.limits(),
            window: vec![0; WINDOW_SIZE],
            prev: vec![0; W_SIZE],
            head: vec![0; HASH_SIZE],
            running_hash: 0,
            position: 0,
            block_start: Some(0),
            lookahead: 0,
            current: none,
            previous: none,
            match_available: false,
            block: BlockWriter::new(),
        }
    }

    pub(crate) fn deflate_slow(mut self) -> Vec<u8> {
        loop {
            if self.lookahead < MIN_LOOKAHEAD {
                self.fill_window();
                if self.lookahead == 0 {
                    break;
                }
            }
            let hash_head = if self.lookahead >= MIN_MATCH {
                self.insert_string(self.position);
                self.chain_after(self.position)
            } else {
                END_OF_CHAIN
            };
            self.previous = self.current;
            self.current.length = MIN_MATCH - 1;
            if hash_head != END_OF_CHAIN
                && self.previous.length < self.limits.max_lazy_match
                && self.position - hash_head <= MAX_DIST
            {
                self.current = self.longest_match(hash_head);
                if self.current.length == MIN_MATCH
                    && self.position.wrapping_sub(self.current.start) > TOO_FAR
                {
                    self.current.length = MIN_MATCH - 1;
                }
            }
            if self.previous.length >= MIN_MATCH && self.current.length <= self.previous.length {
                self.emit_previous_match();
            } else if self.match_available {
                self.emit_previous_literal();
            } else {
                self.match_available = true;
                self.position += 1;
                self.lookahead -= 1;
            }
        }
        if self.match_available {
            self.block.tally_literal(self.window[self.position - 1]);
        }
        self.flush_block(BlockEnd::Final);
        self.block.into_output()
    }

    fn emit_previous_match(&mut self) {
        let max_insert = self.position + self.lookahead - MIN_MATCH;
        let distance = u16::try_from(self.position - 1 - self.previous.start)
            .expect("a match is at most MAX_DIST bytes away");
        let length = u8::try_from(self.previous.length - MIN_MATCH)
            .expect("a match is at most MAX_MATCH bytes long");
        self.block.tally_match(distance, length);
        self.lookahead -= self.previous.length - 1;
        for _ in 0..self.previous.length - 2 {
            self.position += 1;
            if self.position <= max_insert {
                self.insert_string(self.position);
            }
        }
        self.match_available = false;
        self.current.length = MIN_MATCH - 1;
        self.position += 1;
        if self.block.is_full() {
            self.flush_block(BlockEnd::More);
        }
    }

    fn emit_previous_literal(&mut self) {
        self.block.tally_literal(self.window[self.position - 1]);
        if self.block.is_full() {
            self.flush_block(BlockEnd::More);
        }
        self.position += 1;
        self.lookahead -= 1;
    }

    fn flush_block(&mut self, end: BlockEnd) {
        let stored = self
            .block_start
            .map(|start| &self.window[start..self.position]);
        self.block.flush_block(stored, end);
        self.block_start = Some(self.position);
    }

    fn insert_string(&mut self, position: usize) {
        self.update_hash(self.window[position + MIN_MATCH - 1]);
        self.prev[position & W_MASK] = self.head[self.running_hash];
        self.head[self.running_hash] = to_window_position(position);
    }

    fn chain_after(&self, position: usize) -> usize {
        usize::from(self.prev[position & W_MASK])
    }

    fn update_hash(&mut self, byte: u8) {
        self.running_hash = ((self.running_hash << HASH_SHIFT) ^ usize::from(byte)) & HASH_MASK;
    }

    fn longest_match(&self, mut cur_match: usize) -> Match {
        let window = &self.window;
        let scan = self.position;
        let mut chain_length = self.limits.max_chain;
        let mut best = Match {
            start: self.current.start,
            length: self.previous.length,
        };
        let nice_match = self.limits.nice_match.min(self.lookahead);
        let limit = self.position.saturating_sub(MAX_DIST);
        if self.previous.length >= self.limits.good_match {
            chain_length >>= 2;
        }
        let mut scan_end1 = window[scan + best.length - 1];
        let mut scan_end = window[scan + best.length];
        loop {
            let candidate = cur_match;
            if window[candidate + best.length] == scan_end
                && window[candidate + best.length - 1] == scan_end1
                && window[candidate] == window[scan]
                && window[candidate + 1] == window[scan + 1]
            {
                let len = MIN_MATCH
                    + window[scan + MIN_MATCH..scan + MAX_MATCH]
                        .iter()
                        .zip(&window[candidate + MIN_MATCH..])
                        .take_while(|(a, b)| a == b)
                        .count();
                if len > best.length {
                    best = Match {
                        start: candidate,
                        length: len,
                    };
                    if len >= nice_match {
                        break;
                    }
                    scan_end1 = window[scan + len - 1];
                    scan_end = window[scan + len];
                }
            }
            cur_match = self.chain_after(cur_match);
            chain_length -= 1;
            if cur_match <= limit || chain_length == 0 {
                break;
            }
        }
        best.length = best.length.min(self.lookahead);
        best
    }

    fn fill_window(&mut self) {
        loop {
            let mut more = WINDOW_SIZE - self.lookahead - self.position;
            if self.position >= W_SIZE + MAX_DIST {
                self.window.copy_within(W_SIZE..2 * W_SIZE - more, 0);
                self.current.start = self.current.start.wrapping_sub(W_SIZE);
                self.position -= W_SIZE;
                self.block_start = self.block_start.and_then(|start| start.checked_sub(W_SIZE));
                self.slide_hash();
                more += W_SIZE;
            }
            if self.input.is_empty() {
                break;
            }
            let (read, rest) = self.input.split_at(more.min(self.input.len()));
            let end = self.position + self.lookahead;
            self.window[end..end + read.len()].copy_from_slice(read);
            self.input = rest;
            self.lookahead += read.len();
            if self.lookahead >= MIN_MATCH {
                self.running_hash = usize::from(self.window[self.position]);
                self.update_hash(self.window[self.position + 1]);
            }
            if self.lookahead >= MIN_LOOKAHEAD || self.input.is_empty() {
                break;
            }
        }
    }

    fn slide_hash(&mut self) {
        for position in self.head.iter_mut().chain(self.prev.iter_mut()) {
            *position = to_window_position(usize::from(*position).saturating_sub(W_SIZE));
        }
    }
}
