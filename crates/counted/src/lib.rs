// SPDX-License-Identifier: GPL-3.0-only

//! A count written with the singular or the plural of its noun.

#![forbid(unsafe_code)]

use std::fmt::Display;

/// `count` followed by `singular` when it is one, by `plural` otherwise, as in "1 place" or
/// "3 places".
#[must_use]
pub fn counted<N>(count: N, singular: &str, plural: &str) -> String
where
    N: Copy + Display + PartialEq + From<u8>,
{
    let noun = if count == N::from(1) {
        singular
    } else {
        plural
    };
    format!("{count} {noun}")
}
