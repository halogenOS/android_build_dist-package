// SPDX-FileCopyrightText: 1995-2026 Jean-loup Gailly and Mark Adler
// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: Zlib
// Altered from deflate.c and trees.c of zlib 1.3.2: ported to Rust for the settings of signapk.

/// The compression level of zlib whose settings the deflater uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// zlib level 6, its default.
    Six,
    /// zlib level 9, its best compression.
    Nine,
}

#[derive(Clone, Copy)]
pub(crate) struct LazyLimits {
    pub(crate) good_match: usize,
    pub(crate) max_lazy_match: usize,
    pub(crate) nice_match: usize,
    pub(crate) max_chain: usize,
}

impl Level {
    pub(crate) const fn limits(self) -> LazyLimits {
        match self {
            Self::Six => LazyLimits {
                good_match: 8,
                max_lazy_match: 16,
                nice_match: 128,
                max_chain: 128,
            },
            Self::Nine => LazyLimits {
                good_match: 32,
                max_lazy_match: 258,
                nice_match: 258,
                max_chain: 4096,
            },
        }
    }
}
