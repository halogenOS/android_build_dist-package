// SPDX-License-Identifier: GPL-3.0-or-later

#![forbid(unsafe_code)]

use std::fmt::Display;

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
