// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-or-later

use std::str::FromStr;

use release::{ImagePath, PartitionName, StockFirmware};

use super::{UnfreeFiles, UnfreeOrigin};

const PART_ADDRESS: &str = "https://github.com/maker/archive/releases/download/v1/images.7z";

fn image_archive_document() -> String {
    let digest = "a".repeat(64);
    format!(
        r#"{{
  "format": 3,
  "sources": [{{
    "name": "firmware",
    "image_archive": {{"parts": [
      {{"url": "{PART_ADDRESS}.001", "sha256": "{digest}", "size": 2000}},
      {{"url": "{PART_ADDRESS}.002", "sha256": "{digest}", "size": 600}}
    ]}}
  }}],
  "files": [{{
    "partition": "vendor",
    "path": "etc/wifi/config.ini",
    "tree": "device/config.ini",
    "source": "firmware",
    "source_path": "vendor/etc/wifi/config.ini",
    "source_sha256": "{digest}",
    "source_size": 10,
    "delta": "device/config.ini.delta.json",
    "installed_sha256": "{digest}"
  }}]
}}"#
    )
}

#[test]
fn an_image_archive_source_is_the_stock_firmware_with_its_parts_in_order() {
    let mut files = UnfreeFiles::from_json(&image_archive_document()).unwrap();

    let Some(StockFirmware::ImageArchive { parts }) = files.stock_firmware() else {
        panic!("the stock firmware is not an image archive");
    };
    let names: Vec<_> = parts.iter().map(|part| part.file_name.as_str()).collect();
    assert_eq!(names, ["images.7z.001", "images.7z.002"]);

    let vendor = PartitionName::from_str("vendor").unwrap();
    let listed = files
        .take(
            &vendor,
            &ImagePath::from_str("etc/wifi/config.ini").unwrap(),
        )
        .unwrap();
    assert!(matches!(
        listed.origin,
        UnfreeOrigin::Stock { partition, path }
            if partition == vendor && path.as_str() == "etc/wifi/config.ini"
    ));
}
