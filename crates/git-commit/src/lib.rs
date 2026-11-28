// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

//! The name of a git commit.

#![forbid(unsafe_code)]

use std::error::Error;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

const COMMIT_DIGITS: usize = 40;

/// The SHA-1 name of a git commit: 40 lowercase hexadecimal digits.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
#[cfg_attr(feature = "tsify", derive(tsify::Tsify))]
#[serde(try_from = "String", into = "String")]
pub struct GitCommit(String);

impl GitCommit {
    /// The 40 digits of the name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for GitCommit {
    type Err = NotGitCommit;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        text.to_owned().try_into()
    }
}

impl TryFrom<String> for GitCommit {
    type Error = NotGitCommit;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        let is_commit = text.len() == COMMIT_DIGITS
            && text
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
        if is_commit {
            Ok(Self(text))
        } else {
            Err(NotGitCommit(text))
        }
    }
}

impl From<GitCommit> for String {
    fn from(commit: GitCommit) -> Self {
        commit.0
    }
}

impl fmt::Display for GitCommit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Text that is not the SHA-1 name of a git commit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NotGitCommit(pub String);

impl fmt::Display for NotGitCommit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:?} is not a commit: it must be 40 lowercase hexadecimal digits",
            self.0
        )
    }
}

impl Error for NotGitCommit {}
