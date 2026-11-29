// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::str::FromStr;

use release::{ImagePath, PartitionName, Source, SourceIndex};

use super::{UnfreeFiles, UnfreeImageOrigin, UnfreeOrigin};

const PART_ADDRESS: &str = "https://github.com/maker/archive/releases/download/v1";

fn two_archives_document() -> String {
    let digest = "a".repeat(64);
    format!(
        r#"{{
  "format": 3,
  "sources": [{{
    "name": "logical",
    "image_archive": {{"parts": [
      {{"url": "{PART_ADDRESS}/logical.7z.001", "sha256": "{digest}", "size": 2000}},
      {{"url": "{PART_ADDRESS}/logical.7z.002", "sha256": "{digest}", "size": 600}}
    ]}}
  }}, {{
    "name": "firmware",
    "image_archive": {{"parts": [
      {{"url": "{PART_ADDRESS}/firmware.7z", "sha256": "{digest}", "size": 900}}
    ]}}
  }}],
  "files": [{{
    "partition": "vendor",
    "path": "etc/wifi/config.ini",
    "tree": "device/config.ini",
    "source": "logical",
    "source_path": "vendor/etc/wifi/config.ini",
    "source_sha256": "{digest}",
    "source_size": 10,
    "delta": "device/config.ini.delta.json",
    "installed_sha256": "{digest}"
  }}, {{
    "partition": "modem.img",
    "path": "",
    "tree": "vendor/radio/modem.img",
    "source": "firmware",
    "source_path": "modem",
    "source_sha256": "{digest}",
    "installed_sha256": "{digest}"
  }}]
}}"#
    )
}

#[test]
fn each_image_archive_is_a_source_of_its_own() {
    let mut files = UnfreeFiles::from_json(&two_archives_document()).unwrap();

    let part_names: Vec<Vec<&str>> = files
        .sources()
        .iter()
        .map(|source| {
            source
                .stock_packages()
                .iter()
                .map(|part| part.file_name.as_str())
                .collect()
        })
        .collect();
    assert_eq!(
        part_names,
        [
            vec!["firmware.7z"],
            vec!["logical.7z.001", "logical.7z.002"]
        ]
    );
    assert!(
        files
            .sources()
            .iter()
            .all(|source| matches!(source, Source::ImageArchive { .. }))
    );

    let vendor = PartitionName::from_str("vendor").unwrap();
    let listed = files
        .take(
            &vendor,
            &ImagePath::from_str("etc/wifi/config.ini").unwrap(),
        )
        .unwrap();
    assert!(matches!(
        listed.origin,
        UnfreeOrigin::Stock { source: SourceIndex(1), partition, path, .. }
            if partition == vendor && path.as_str() == "etc/wifi/config.ini"
    ));
}

#[test]
fn a_partition_name_alone_names_the_whole_image_of_an_archive() {
    let mut files = UnfreeFiles::from_json(&two_archives_document()).unwrap();

    let modem = PartitionName::from_str("modem").unwrap();
    let image = files.take_image(&modem).unwrap();
    assert!(matches!(
        image.origin,
        UnfreeImageOrigin::Stock { source: SourceIndex(0), partition } if partition == modem
    ));
}
