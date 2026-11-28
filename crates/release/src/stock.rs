// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use serde::{Deserialize, Serialize};
use sha256::Sha256Digest;

use crate::{StockPackageAddress, StockPackageName};

/// A stock firmware package from which a release takes files, with where it is downloaded.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "tsify", derive(tsify::Tsify))]
#[serde(deny_unknown_fields)]
pub struct StockPackage {
    /// The file name of the package.
    pub file_name: StockPackageName,
    /// The HTTPS address from which the package is downloaded.
    pub address: StockPackageAddress,
    /// The SHA-256 of the package.
    pub sha256: Sha256Digest,
    /// The number of bytes of the package.
    pub size: u64,
}
