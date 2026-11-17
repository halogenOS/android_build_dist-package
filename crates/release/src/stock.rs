// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-or-later

use serde::{Deserialize, Serialize};
use sha256::Sha256Digest;

use crate::{LibraryName, StockPackageAddress, StockPackageName};

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum StockFirmware {
    OtaPackage(StockPackage),
    ImageArchive { parts: Vec<StockPackage> },
}

impl StockFirmware {
    #[must_use]
    pub fn files(&self) -> &[StockPackage] {
        match self {
            Self::OtaPackage(package) => std::slice::from_ref(package),
            Self::ImageArchive { parts } => parts,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StockPackage {
    pub file_name: StockPackageName,
    pub address: StockPackageAddress,
    pub sha256: Sha256Digest,
    pub size: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "edit", rename_all = "snake_case", deny_unknown_fields)]
pub enum StockFixup {
    ReplaceNeeded { from: LibraryName, to: LibraryName },
    AddNeeded { library: LibraryName },
    SetSoname { soname: LibraryName },
}

#[cfg(test)]
mod tests {
    use super::StockFirmware;

    const PACKAGE: &str = r#""file_name": "full.zip", "address": "https://example.com/full.zip",
        "sha256": "0000000000000000000000000000000000000000000000000000000000000000", "size": 7"#;

    #[test]
    fn each_kind_of_firmware_reads_back_as_written() {
        for text in [
            format!(r#"{{"kind": "ota_package", {PACKAGE}}}"#),
            format!(r#"{{"kind": "image_archive", "parts": [{{{PACKAGE}}}, {{{PACKAGE}}}]}}"#),
        ] {
            let firmware: StockFirmware = serde_json::from_str(&text).unwrap();
            let written = serde_json::to_string(&firmware).unwrap();
            assert_eq!(
                serde_json::from_str::<StockFirmware>(&written).unwrap(),
                firmware
            );
        }
    }

    #[test]
    fn a_package_with_an_unknown_field_is_refused() {
        let text = format!(r#"{{"kind": "ota_package", "extra": 1, {PACKAGE}}}"#);
        assert!(serde_json::from_str::<StockFirmware>(&text).is_err());
    }
}
