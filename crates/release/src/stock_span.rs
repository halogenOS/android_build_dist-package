// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::fmt;

use serde::{Deserialize, Serialize};

#[cfg(test)]
mod tests;

/// Where a stock file lies in the image of its stock partition: the number of its inode, by
/// which a reader opens it without a path lookup, and the bytes of the image that a copy of it
/// reads, from `start` to `end`, both included.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "tsify", derive(tsify::Tsify))]
#[serde(try_from = "ListedStockSpan")]
pub struct StockSpan {
    inode: u64,
    start: u64,
    end: u64,
}

impl StockSpan {
    /// The span of the file with the inode `inode` whose copy reads the bytes from `start` to
    /// `end` of its image, both included.
    ///
    /// # Errors
    ///
    /// Fails when `end` comes before `start`.
    pub fn new(inode: u64, start: u64, end: u64) -> Result<Self, SpanEndsBeforeStart> {
        if start > end {
            return Err(SpanEndsBeforeStart { start, end });
        }
        Ok(Self { inode, start, end })
    }

    /// The number of the inode of the file: the ext4 inode number or the EROFS node id.
    #[must_use]
    pub fn inode(&self) -> u64 {
        self.inode
    }

    /// The offset in the image of the first byte that a copy of the file reads.
    #[must_use]
    pub fn start(&self) -> u64 {
        self.start
    }

    /// The offset in the image of the last byte that a copy of the file reads.
    #[must_use]
    pub fn end(&self) -> u64 {
        self.end
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListedStockSpan {
    inode: u64,
    start: u64,
    end: u64,
}

impl TryFrom<ListedStockSpan> for StockSpan {
    type Error = SpanEndsBeforeStart;

    fn try_from(listed: ListedStockSpan) -> Result<Self, Self::Error> {
        Self::new(listed.inode, listed.start, listed.end)
    }
}

/// A span of a stock file whose last byte comes before its first.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpanEndsBeforeStart {
    /// The offset of the first byte.
    pub start: u64,
    /// The offset of the last byte.
    pub end: u64,
}

impl fmt::Display for SpanEndsBeforeStart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the span of a stock file ends at byte {} of its image, before its start at byte {}",
            self.end, self.start
        )
    }
}

impl std::error::Error for SpanEndsBeforeStart {}
