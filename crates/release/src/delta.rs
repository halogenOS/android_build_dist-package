// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use byte_delta::DeltaPieces;
use serde::{Deserialize, Serialize};
use sha256::Sha256Digest;

/// Our edit of a fetched file: the delta that makes the edited file, and the facts of the edited
/// file.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "tsify", derive(tsify::Tsify))]
#[serde(deny_unknown_fields)]
pub struct Edit {
    /// The delta that makes the edited file from the fetched file.
    pub delta: Delta,
    /// The SHA-256 of the edited file.
    pub sha256: Sha256Digest,
    /// The number of bytes of the edited file.
    pub size: u64,
}

/// Where the delta of an edit is stored.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "tsify", derive(tsify::Tsify))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Delta {
    /// The pieces of the delta, in the manifest.
    Inline {
        /// The pieces.
        pieces: DeltaPieces,
    },
    /// A delta file published by the release beside its manifest.
    File {
        /// The SHA-256 of the delta file, used as its file name.
        sha256: Sha256Digest,
        /// The number of bytes of the delta file.
        size: u64,
    },
}
