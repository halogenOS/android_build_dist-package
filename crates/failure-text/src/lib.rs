// SPDX-License-Identifier: GPL-3.0-or-later

#![forbid(unsafe_code)]

use std::fmt::Display;

pub const REPORT_DEFECT: &str = "This is a defect of dist-package. Report it with this message.";

#[must_use]
pub fn cause_sentence(cause: impl Display) -> String {
    let cause = cause.to_string();
    let sentence = cause.strip_suffix('.').unwrap_or(&cause);
    format!("{sentence}.")
}

#[must_use]
pub fn join_cause_and_next_step(cause: impl Display, next_step: impl Display) -> String {
    format!("{} {next_step}", cause_sentence(cause))
}

#[cfg(test)]
mod tests;
