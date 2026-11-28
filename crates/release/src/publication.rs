// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only
//! The tag and the title under which a release is published.

use std::cmp::Ordering;
use std::fmt;
use std::str::FromStr;

use chrono::NaiveDateTime;

use crate::date::read_exactly;
use crate::{InvalidText, ReleaseName, TextKind};

/// The word in a published title that the device codename follows.
const DEVICE_MARKER: &str = "for";

/// How a release tag writes the time of its build.
const BUILD_TIME_FORMAT: &str = "%Y%m%d.%H%M";

/// The kind of build of a release, written at the end of its tag.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum BuildKind {
    /// A build for testing.
    Test,
    /// A build that becomes a release when its testing finds nothing that stops it.
    ReleaseCandidate,
    /// A release.
    Release,
}

impl BuildKind {
    /// The text of the kind at the end of a release tag.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Test => "tb",
            Self::ReleaseCandidate => "rcb",
            Self::Release => "rb",
        }
    }

    /// The place of the kind in the order of kinds: a build is tested first, then becomes a
    /// release candidate, then a release.
    fn rank(self) -> u8 {
        match self {
            Self::Test => 0,
            Self::ReleaseCandidate => 1,
            Self::Release => 2,
        }
    }
}

impl Ord for BuildKind {
    fn cmp(&self, other: &Self) -> Ordering {
        self.rank().cmp(&other.rank())
    }
}

impl PartialOrd for BuildKind {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl FromStr for BuildKind {
    type Err = InvalidText;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        [Self::Test, Self::ReleaseCandidate, Self::Release]
            .into_iter()
            .find(|kind| kind.code() == text)
            .ok_or_else(|| InvalidText {
                kind: TextKind::BuildKind,
                text: text.to_owned(),
            })
    }
}

impl fmt::Display for BuildKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// The tag of a published release, `yyyyMMdd.HHmm.<build number>-<kind>`, as the release
/// publisher writes it. Tags order by the time of the build, then by the build number, then by
/// the kind.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ReleaseTag {
    /// The time of the build, to the minute.
    pub built_at: NaiveDateTime,
    /// The number of the build.
    pub number: u32,
    /// The kind of the build.
    pub kind: BuildKind,
}

impl FromStr for ReleaseTag {
    type Err = InvalidText;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        read_tag(text).ok_or_else(|| InvalidText {
            kind: TextKind::ReleaseTag,
            text: text.to_owned(),
        })
    }
}

impl fmt::Display for ReleaseTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.{}-{}",
            self.built_at.format(BUILD_TIME_FORMAT),
            self.number,
            self.kind
        )
    }
}

fn read_tag(text: &str) -> Option<ReleaseTag> {
    let (build, kind) = text.split_once('-')?;
    let (built_at, number) = build.rsplit_once('.')?;
    Some(ReleaseTag {
        built_at: read_exactly(built_at, BUILD_TIME_FORMAT)?,
        number: number
            .parse()
            .ok()
            .filter(|parsed: &u32| parsed.to_string() == number)?,
        kind: kind.parse().ok()?,
    })
}

/// The device of a published release: the codename after `for` at the end of its title.
#[must_use]
pub fn title_device(title: &str) -> Option<ReleaseName> {
    let (start, codename) = title.trim_end().rsplit_once(' ')?;
    let is_codename = codename
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || character == '_');
    if !start.ends_with(DEVICE_MARKER) || !is_codename {
        return None;
    }
    ReleaseName::from_str(codename).ok()
}
