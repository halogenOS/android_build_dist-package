// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use serde::{Deserialize, Serialize};
use sha256::Sha256Digest;

use crate::{StockPackageAddress, StockPackageName};

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "tsify", derive(tsify::Tsify))]
#[serde(deny_unknown_fields)]
pub struct StockPackage {
    pub file_name: StockPackageName,
    pub address: StockPackageAddress,
    pub sha256: Sha256Digest,
    pub size: u64,
}
