// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-or-later

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::ReleaseError;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(try_from = "u32", into = "u32")]
pub enum FormatVersion {
    V1,
}

impl FormatVersion {
    pub const LATEST: Self = Self::V1;

    #[must_use]
    pub fn number(self) -> u32 {
        match self {
            Self::V1 => 1,
        }
    }
}

impl TryFrom<u32> for FormatVersion {
    type Error = ReleaseError;

    fn try_from(number: u32) -> Result<Self, Self::Error> {
        [Self::V1]
            .into_iter()
            .find(|version| version.number() == number)
            .ok_or(ReleaseError::UnsupportedFormat { found: number })
    }
}

impl From<FormatVersion> for u32 {
    fn from(version: FormatVersion) -> Self {
        version.number()
    }
}

#[derive(Deserialize)]
struct FormatProbe {
    format: u32,
}

pub(crate) fn read_document<T: DeserializeOwned>(text: &str) -> Result<T, ReleaseError> {
    let probe: FormatProbe = serde_json::from_str(text).map_err(ReleaseError::Json)?;
    let _readable = FormatVersion::try_from(probe.format)?;
    serde_json::from_str(text).map_err(ReleaseError::Json)
}
