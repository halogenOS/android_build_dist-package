// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use serde::{Deserialize, Serialize};

use crate::v1::ReleasePartsV1;
use crate::{ReleaseError, ReleaseParts};

/// The version of the format of a release manifest.
///
/// The updaterd of the release before a release reads that release. A release in a format
/// unreadable by the updaterd of the release before it is published only beside the same
/// release in a format readable by that updaterd.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(try_from = "u32", into = "u32")]
pub enum FormatVersion {
    /// The first format.
    V1,
    /// Lists every public source in one list: git repositories, OTA packages and image archives.
    V2,
    /// Lists the span of a stock file in the image of its stock partition.
    V3,
    /// Lists limited requirements and the uncompressed payload of the package.
    V4,
    /// Lists Virtual A/B Compression settings and per-partition COW estimates of the super
    /// partition.
    V5,
}

impl FormatVersion {
    /// The format written by this version.
    pub const LATEST: Self = Self::V5;

    /// The number of the format in a manifest.
    #[must_use]
    pub fn number(self) -> u32 {
        match self {
            Self::V1 => 1,
            Self::V2 => 2,
            Self::V3 => 3,
            Self::V4 => 4,
            Self::V5 => 5,
        }
    }

    /// Whether the document lists requirements limited to one product and requirements of the
    /// variant, a slot or the type of a partition.
    #[must_use]
    pub fn lists_limited_requirements(self) -> bool {
        match self {
            Self::V1 | Self::V2 | Self::V3 => false,
            Self::V4 | Self::V5 => true,
        }
    }

    /// Whether the package of a release lists its uncompressed payload.
    #[must_use]
    pub fn lists_uncompressed_payload(self) -> bool {
        match self {
            Self::V1 | Self::V2 | Self::V3 => false,
            Self::V4 | Self::V5 => true,
        }
    }

    /// Whether a stock file lists its span in the image of its stock partition.
    #[must_use]
    pub fn lists_stock_spans(self) -> bool {
        match self {
            Self::V1 | Self::V2 => false,
            Self::V3 | Self::V4 | Self::V5 => true,
        }
    }

    /// Whether the super partition of a release may list its Virtual A/B Compression settings and
    /// per-partition COW estimates.
    #[must_use]
    pub fn lists_snapshot_compression(self) -> bool {
        match self {
            Self::V1 | Self::V2 | Self::V3 | Self::V4 => false,
            Self::V5 => true,
        }
    }
}

impl TryFrom<u32> for FormatVersion {
    type Error = ReleaseError;

    fn try_from(number: u32) -> Result<Self, Self::Error> {
        [Self::V1, Self::V2, Self::V3, Self::V4, Self::V5]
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

/// The release that `text` describes, in the model of the latest format.
pub(crate) fn read_release_parts(text: &str) -> Result<ReleaseParts, ReleaseError> {
    let probe: FormatProbe = serde_json::from_str(text).map_err(ReleaseError::Json)?;
    match FormatVersion::try_from(probe.format)? {
        FormatVersion::V1 => serde_json::from_str::<ReleasePartsV1>(text).map(ReleaseParts::from),
        FormatVersion::V2 | FormatVersion::V3 | FormatVersion::V4 | FormatVersion::V5 => {
            serde_json::from_str(text)
        }
    }
    .map_err(ReleaseError::Json)
}
