// SPDX-FileCopyrightText: 2011-2020 Yann Collet
// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: BSD-2-Clause

//! LZ4 HC compression at level 9 of the start of an input into a block of a given size.

#![forbid(unsafe_code)]

mod block;
mod match_finder;

use std::error::Error;
use std::fmt;

use block::BlockWriter;
use match_finder::{Match, MatchFinder};

const MINMATCH: usize = 4;
const MFLIMIT: usize = 12;
const LASTLITERALS: usize = 5;
const MIN_LENGTH: usize = MFLIMIT + 1;
const OPTIMAL_ML: usize = 18;
const MAX_INPUT_LEN: usize = 0x7E00_0000;

/// An LZ4 block that contains the longest start of an input that fits it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FittedBlock {
    /// The compressed bytes of the block.
    pub bytes: Vec<u8>,
    /// The number of bytes from the start of the input contained in the block.
    pub consumed: usize,
}

/// Why an input cannot be compressed into an LZ4 block.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompressError {
    /// The block does not have room for a byte.
    NoCapacity,
    /// The input is longer than LZ4 compresses at once.
    InputTooLong {
        /// The number of bytes of the input.
        len: usize,
    },
}

impl fmt::Display for CompressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoCapacity => f.write_str("an LZ4 block of 0 bytes contains nothing"),
            Self::InputTooLong { len } => write!(
                f,
                "LZ4 compresses at most {MAX_INPUT_LEN} bytes at once, not {len}"
            ),
        }
    }
}

impl Error for CompressError {}

/// Compresses the longest start of `input` that fits an LZ4 block of `capacity` bytes, at LZ4 HC
/// level 9.
///
/// # Errors
///
/// Fails when `capacity` is 0, or when `input` is longer than `0x7E00_0000` bytes.
pub fn compress_level_9_to_fit(
    input: &[u8],
    capacity: usize,
) -> Result<FittedBlock, CompressError> {
    if capacity < 1 {
        return Err(CompressError::NoCapacity);
    }
    if input.len() > MAX_INPUT_LEN {
        return Err(CompressError::InputTooLong { len: input.len() });
    }
    let mut writer = BlockWriter::new(capacity);
    let mut cursor = Cursor { at: 0, anchor: 0 };
    if input.len() >= MIN_LENGTH
        && let Err(unwritten) = write_sequences(input, &mut writer, &mut cursor)
    {
        writer.write_overflowing(input, &mut cursor, unwritten);
    }
    let (bytes, consumed) = writer.finish(input, cursor.anchor);
    Ok(FittedBlock { bytes, consumed })
}

struct Cursor {
    at: usize,
    anchor: usize,
}

struct Search<'a> {
    finder: MatchFinder<'a>,
    start_limit: usize,
    end_limit: usize,
}

impl<'a> Search<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self {
            finder: MatchFinder::new(input),
            start_limit: input.len() - MFLIMIT,
            end_limit: input.len() - LASTLITERALS,
        }
    }

    fn find_at(&mut self, at: usize) -> Match {
        self.finder
            .find_wider_match(at, at, self.end_limit, MINMATCH - 1)
    }

    fn find_overlapping(
        &mut self,
        previous_at: usize,
        previous: Match,
        overlap: usize,
    ) -> (usize, Match) {
        if previous_at + previous.len > self.start_limit {
            return (previous_at, Match::NONE);
        }
        let start = previous_at + previous.len - overlap;
        let found = self
            .finder
            .find_wider_match(start, previous_at, self.end_limit, previous.len);
        (start - found.back, found)
    }
}

fn write_sequences(
    input: &[u8],
    writer: &mut BlockWriter,
    cursor: &mut Cursor,
) -> Result<(), Match> {
    let mut sequences = Sequences {
        input,
        search: Search::new(input),
        writer,
        cursor,
    };
    while sequences.cursor.at <= sequences.search.start_limit {
        let m1 = sequences.search.find_at(sequences.cursor.at);
        if m1.len < MINMATCH {
            sequences.cursor.at += 1;
        } else {
            sequences.write_from(m1)?;
        }
    }
    Ok(())
}

enum Search3End {
    Written,
    Search2 { m1: Match, start0: usize, m0: Match },
}

struct Sequences<'a, 'w> {
    input: &'a [u8],
    search: Search<'a>,
    writer: &'w mut BlockWriter,
    cursor: &'w mut Cursor,
}

impl Sequences<'_, '_> {
    fn write_from(&mut self, mut m1: Match) -> Result<(), Match> {
        let mut start0 = self.cursor.at;
        let mut m0 = m1;
        loop {
            let at = self.cursor.at;
            let (start2, m2) = self.search.find_overlapping(at, m1, 2);
            if m2.len <= m1.len {
                return self.write(m1);
            }
            if start0 < at && start2 < at + m0.len {
                self.cursor.at = start0;
                m1 = m0;
            }
            if start2 - self.cursor.at < 3 {
                self.cursor.at = start2;
                m1 = m2;
                continue;
            }
            match self.search3(m1, start2, m2)? {
                Search3End::Written => return Ok(()),
                Search3End::Search2 {
                    m1: next,
                    start0: next_start0,
                    m0: next_m0,
                } => {
                    m1 = next;
                    start0 = next_start0;
                    m0 = next_m0;
                }
            }
        }
    }

    fn search3(
        &mut self,
        mut m1: Match,
        mut start2: usize,
        mut m2: Match,
    ) -> Result<Search3End, Match> {
        loop {
            let at = self.cursor.at;
            if start2 - at < OPTIMAL_ML {
                let kept = kept_len(at, m1.len, start2, m2.len);
                move_start_forward(&mut start2, &mut m2, at + kept);
            }
            let (start3, m3) = self.search.find_overlapping(start2, m2, 3);
            if m3.len <= m2.len {
                if start2 < at + m1.len {
                    m1.len = start2 - at;
                }
                self.write(m1)?;
                self.cursor.at = start2;
                self.write(m2)?;
                return Ok(Search3End::Written);
            }
            if start3 < at + m1.len + 3 {
                if start3 >= at + m1.len {
                    if start2 < at + m1.len {
                        move_start_forward(&mut start2, &mut m2, at + m1.len);
                        if m2.len < MINMATCH {
                            start2 = start3;
                            m2 = m3;
                        }
                    }
                    self.write(m1)?;
                    self.cursor.at = start3;
                    return Ok(Search3End::Search2 {
                        m1: m3,
                        start0: start2,
                        m0: m2,
                    });
                }
                start2 = start3;
                m2 = m3;
                continue;
            }
            if start2 < at + m1.len {
                if start2 - at < OPTIMAL_ML {
                    m1.len = kept_len(at, m1.len, start2, m2.len);
                    move_start_forward(&mut start2, &mut m2, at + m1.len);
                } else {
                    m1.len = start2 - at;
                }
            }
            self.write(m1)?;
            self.cursor.at = start2;
            m1 = m2;
            start2 = start3;
            m2 = m3;
        }
    }

    fn write(&mut self, found: Match) -> Result<(), Match> {
        self.writer
            .write_fitting_sequence(self.input, self.cursor, found)
    }
}

fn kept_len(at: usize, first_len: usize, start2: usize, second_len: usize) -> usize {
    let kept = first_len.min(OPTIMAL_ML);
    if at + kept > start2 + second_len - MINMATCH {
        start2 - at + second_len - MINMATCH
    } else {
        kept
    }
}

fn move_start_forward(start: &mut usize, found: &mut Match, to: usize) {
    if to > *start {
        found.len -= to - *start;
        *start = to;
    }
}

#[cfg(test)]
mod tests;
