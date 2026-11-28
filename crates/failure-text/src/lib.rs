// SPDX-License-Identifier: GPL-3.0-only

//! The sentences of a failure message: its cause, then the next step for the reader.

#![forbid(unsafe_code)]

use std::fmt::Display;

/// The next step of a failure caused only by a defect of dist-package.
pub const REPORT_DEFECT: &str = "This is a defect of dist-package. Report it with this message.";

/// `cause` as one sentence that ends with exactly one period.
#[must_use]
pub fn cause_sentence(cause: impl Display) -> String {
    let cause = cause.to_string();
    let sentence = cause.strip_suffix('.').unwrap_or(&cause);
    format!("{sentence}.")
}

/// `cause` as a sentence, followed by `next_step`.
#[must_use]
pub fn join_cause_and_next_step(cause: impl Display, next_step: impl Display) -> String {
    format!("{} {next_step}", cause_sentence(cause))
}

#[cfg(test)]
mod tests;
