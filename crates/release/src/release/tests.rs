// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::str::FromStr;

use blob_fixups::TextLine;
use serde_json::json;

use super::*;
use crate::{
    ApkSignature, Base64Bytes, CowEstimate, DeltaPiece, DeltaPieces, RepositoryPath, Signature,
    SnapshotCompression, SnapshotCompressionFeatures, SuperGroup, SuperGroupName, SuperPartition,
};

const STOCK_SIZE: u64 = 100;
const BLOB_SIZE: u64 = 100;
const CERTIFICATE: &str = "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n";

fn digest() -> Sha256Digest {
    Sha256Digest::of(b"a file of the release")
}

fn signature() -> ApkSignature {
    ApkSignature {
        records_and_block: Signature::new(vec![1]).unwrap(),
        signer_directory_entries: Base64Bytes::new(Vec::new()),
    }
}

fn cut_at(offset: u64) -> ChangeKind {
    ChangeKind::SignatureCut {
        offset,
        signature: signature(),
    }
}

fn app_import_at(offset: u64) -> ChangeKind {
    ChangeKind::AppImport {
        offset,
        signature: signature(),
    }
}

/// The edit that copies the first `len` bytes of its file `times` times.
fn edit_copying(len: u64, times: u64) -> Edit {
    Edit {
        delta: Delta::Inline {
            pieces: DeltaPieces(
                (0..times)
                    .map(|_| DeltaPiece::Copy { offset: 0, len })
                    .collect(),
            ),
        },
        sha256: digest(),
        size: len * times,
    }
}

fn blob_apk_cut_at(offset: u64, edit: Option<Edit>) -> Content {
    blob_apk(cut_at(offset), edit)
}

fn blob_apk(kind: ChangeKind, edit: Option<Edit>) -> Content {
    let size = edit.as_ref().map_or(BLOB_SIZE, |edit| edit.size);
    Content::Changed {
        blob: SourceBlob {
            source: SourceIndex(0),
            path: RepositoryPath::from_str("proprietary/app/Stock.apk").unwrap(),
            sha256: digest(),
            size: BLOB_SIZE,
        },
        edit,
        change: SourceChange {
            kind,
            size: size + 1,
        },
        sha256: digest(),
    }
}

fn stock_apk_cut_at(offset: u64, edit: Option<Edit>) -> Content {
    stock_apk(cut_at(offset), edit)
}

fn stock_apk(kind: ChangeKind, edit: Option<Edit>) -> Content {
    stock_file(
        edit,
        Vec::new(),
        StockChange {
            kind,
            fixed_size: None,
        },
    )
}

fn added_line() -> Fixup {
    Fixup::AddLineIfMissing {
        line: TextLine::try_from("ro.config.added=1".to_owned()).unwrap(),
    }
}

fn fixed_stock_apk_cut_at(offset: u64, fixed_size: Option<u64>) -> Content {
    stock_file(
        None,
        vec![added_line()],
        StockChange {
            kind: cut_at(offset),
            fixed_size,
        },
    )
}

fn stock_file(edit: Option<Edit>, fixups: Vec<Fixup>, change: StockChange) -> Content {
    let size = edit.as_ref().map_or(STOCK_SIZE, |edit| edit.size);
    Content::Stock {
        source: SourceIndex(0),
        partition: PartitionName::from_str("vendor").unwrap(),
        path: ImagePath::from_str("app/Stock.apk").unwrap(),
        stock_sha256: digest(),
        stock_size: STOCK_SIZE,
        stock_span: None,
        edit,
        fixups,
        change: Some(change),
        sha256: digest(),
        size: size + 1,
    }
}

fn ota_package() -> serde_json::Value {
    json!({
        "kind": "ota_package",
        "file_name": "stock.zip",
        "address": "https://example.com/stock.zip",
        "sha256": digest(),
        "size": 1000,
    })
}

fn git_repository() -> serde_json::Value {
    json!({
        "kind": "git",
        "repository": "maker/vendor",
        "commit": "0123456789abcdef0123456789abcdef01234567",
    })
}

fn parts_with(source: &serde_json::Value, content: &Content) -> ReleaseParts {
    serde_json::from_value(json!({
        "format": 2,
        "device": "device",
        "build": "build",
        "requirements": [],
        "sources": [source],
        "images": {"vendor": {
            "kind": "built",
            "size": 4096,
            "sha256": digest(),
            "free_bytes": {"sha256": digest(), "size": 5},
            "unfree_files": {"app/Stock.apk": content},
        }},
        "install": [],
        "package": {
            "facts": {
                "build": {
                    "device": "device",
                    "fingerprint": "maker/device/device:17/CP2A/1:user/release-keys",
                    "incremental": "1",
                    "sdk_level": 37,
                    "security_patch_level": "2026-11-01",
                    "timestamp": 0,
                },
                "ota_certificate": CERTIFICATE,
            },
            "partitions": {},
            "payload_crc32": 0,
            "signatures": {"metadata": "AQID", "payload": "AQID", "whole_file": "AQID"},
            "sha256": digest(),
            "size": 1,
        },
    }))
    .unwrap()
}

fn release_with(source: &serde_json::Value, content: &Content) -> Result<Release, ReleaseError> {
    Release::new(parts_with(source, content))
}

#[test]
fn a_stock_apk_cut_past_its_stock_file_is_refused() {
    let refused = release_with(&ota_package(), &stock_apk_cut_at(STOCK_SIZE + 1, None)).err();
    assert!(
        matches!(
            refused,
            Some(ReleaseError::Content {
                fault: ContentFault::SignatureOutsideStockFile {
                    offset: 101,
                    file_size: STOCK_SIZE,
                },
                ..
            })
        ),
        "{refused:?}"
    );
}

#[test]
fn a_stock_apk_cut_inside_its_stock_file_is_accepted() {
    let accepted = release_with(&ota_package(), &stock_apk_cut_at(STOCK_SIZE, None));
    assert!(accepted.is_ok(), "{accepted:?}");
}

#[test]
fn the_cut_of_an_edited_stock_apk_lies_in_the_edited_file() {
    let doubled = edit_copying(STOCK_SIZE, 2);
    let accepted = release_with(
        &ota_package(),
        &stock_apk_cut_at(STOCK_SIZE + 1, Some(doubled)),
    );
    assert!(accepted.is_ok(), "{accepted:?}");
}

#[test]
fn a_blob_apk_cut_past_its_edited_blob_is_refused() {
    let halved = edit_copying(BLOB_SIZE / 2, 1);
    let refused = release_with(
        &git_repository(),
        &blob_apk_cut_at(BLOB_SIZE / 2 + 1, Some(halved)),
    )
    .err();
    assert!(
        matches!(
            refused,
            Some(ReleaseError::Content {
                fault: ContentFault::SignatureOutsideBlob {
                    offset: 51,
                    file_size: 50,
                },
                ..
            })
        ),
        "{refused:?}"
    );
}

#[test]
fn the_cut_of_an_edited_blob_apk_lies_in_the_edited_file() {
    let doubled = edit_copying(BLOB_SIZE, 2);
    let accepted = release_with(
        &git_repository(),
        &blob_apk_cut_at(BLOB_SIZE + 1, Some(doubled)),
    );
    assert!(accepted.is_ok(), "{accepted:?}");
}

#[test]
fn a_stock_app_import_signed_past_its_installed_file_is_refused() {
    let installed_size = STOCK_SIZE + 1;
    let refused = release_with(
        &ota_package(),
        &stock_apk(app_import_at(installed_size + 1), None),
    )
    .err();
    assert!(
        matches!(
            refused,
            Some(ReleaseError::Content {
                fault: ContentFault::AppImportOutsideInstalledFile {
                    offset: 102,
                    file_size: 101,
                },
                ..
            })
        ),
        "{refused:?}"
    );
}

#[test]
fn a_blob_app_import_signed_past_its_installed_file_is_refused() {
    let installed_size = BLOB_SIZE + 1;
    let refused = release_with(
        &git_repository(),
        &blob_apk(app_import_at(installed_size + 1), None),
    )
    .err();
    assert!(
        matches!(
            refused,
            Some(ReleaseError::Content {
                fault: ContentFault::AppImportOutsideInstalledFile {
                    offset: 102,
                    file_size: 101,
                },
                ..
            })
        ),
        "{refused:?}"
    );
}

#[test]
fn an_app_import_signed_inside_its_installed_file_is_accepted() {
    let accepted = release_with(&ota_package(), &stock_apk(app_import_at(STOCK_SIZE), None));
    assert!(accepted.is_ok(), "{accepted:?}");
}

#[test]
fn a_stock_apk_cut_past_the_file_that_its_fixups_make_is_refused() {
    let fixed_size = STOCK_SIZE - 10;
    let refused = release_with(
        &ota_package(),
        &fixed_stock_apk_cut_at(fixed_size + 1, Some(fixed_size)),
    )
    .err();
    assert!(
        matches!(
            refused,
            Some(ReleaseError::Content {
                fault: ContentFault::SignatureOutsideStockFile {
                    offset: 91,
                    file_size: 90,
                },
                ..
            })
        ),
        "{refused:?}"
    );
}

#[test]
fn the_cut_of_a_fixed_stock_apk_lies_in_the_file_that_its_fixups_make() {
    let accepted = release_with(
        &ota_package(),
        &fixed_stock_apk_cut_at(STOCK_SIZE + 1, Some(2 * STOCK_SIZE)),
    );
    assert!(accepted.is_ok(), "{accepted:?}");
}

#[test]
fn a_stock_change_after_fixups_without_the_size_that_they_make_is_refused() {
    let refused = release_with(&ota_package(), &fixed_stock_apk_cut_at(1, None)).err();
    assert!(
        matches!(
            refused,
            Some(ReleaseError::Content {
                fault: ContentFault::FixedSizeMissing { fixups: 1 },
                ..
            })
        ),
        "{refused:?}"
    );
}

#[test]
fn a_stock_change_without_fixups_that_lists_a_size_after_fixups_is_refused() {
    let change = StockChange {
        kind: cut_at(1),
        fixed_size: Some(STOCK_SIZE),
    };
    let refused = release_with(&ota_package(), &stock_file(None, Vec::new(), change)).err();
    assert!(
        matches!(
            refused,
            Some(ReleaseError::Content {
                fault: ContentFault::FixedSizeWithoutFixups { fixed_size: 100 },
                ..
            })
        ),
        "{refused:?}"
    );
}

fn vendor() -> PartitionName {
    PartitionName::from_str("vendor").unwrap()
}

fn flashing_the_other_slot_of_vendor(logical: bool) -> ReleaseParts {
    let mut parts = parts_with(&ota_package(), &stock_apk_cut_at(STOCK_SIZE, None));
    parts.install = vec![Step::Flash {
        partition: vendor(),
        logical,
        slot: FlashSlot::Other,
    }];
    parts
}

#[test]
fn flashing_the_other_slot_of_a_payload_partition_is_accepted() {
    let mut parts = flashing_the_other_slot_of_vendor(false);
    let _: Option<_> = parts.package.partitions.insert(vendor(), Vec::new());
    let accepted = Release::new(parts);
    assert!(accepted.is_ok(), "{accepted:?}");
}

#[test]
fn flashing_the_other_slot_of_a_partition_outside_the_payload_is_refused() {
    let refused = Release::new(flashing_the_other_slot_of_vendor(false)).err();
    assert!(
        matches!(
            refused,
            Some(ReleaseError::OtherSlotUnwritable(OtherSlotUnwritable {
                logical: false,
                ..
            }))
        ),
        "{refused:?}"
    );
}

#[test]
fn flashing_the_other_slot_of_a_logical_partition_is_refused() {
    let mut parts = flashing_the_other_slot_of_vendor(true);
    let _: Option<_> = parts.package.partitions.insert(vendor(), Vec::new());
    parts.package.facts.super_partition = Some(SuperPartition {
        groups: vec![SuperGroup {
            name: SuperGroupName::from_str("main").unwrap(),
            size: 4096,
            partitions: vec![vendor()],
        }],
        snapshots: false,
        compression: None,
    });
    let refused = Release::new(parts).err();
    assert!(
        matches!(
            refused,
            Some(ReleaseError::OtherSlotUnwritable(OtherSlotUnwritable {
                logical: true,
                ..
            }))
        ),
        "{refused:?}"
    );
}

#[test]
fn a_flash_of_the_current_slot_is_written_without_a_slot() {
    let step = Step::Flash {
        partition: vendor(),
        logical: false,
        slot: FlashSlot::Current,
    };
    let written = json!({"step": "flash", "partition": "vendor", "logical": false});
    assert_eq!(serde_json::to_value(&step).unwrap(), written);
    assert_eq!(serde_json::from_value::<Step>(written).unwrap(), step);
}

#[test]
fn non_vabc_super_partition_keeps_legacy_json_shape() {
    let super_partition = SuperPartition {
        groups: vec![SuperGroup {
            name: SuperGroupName::from_str("main").unwrap(),
            size: 8192,
            partitions: vec![vendor()],
        }],
        snapshots: true,
        compression: None,
    };
    let legacy = json!({
        "groups": [{"name": "main", "size": 8192, "partitions": ["vendor"]}],
        "snapshots": true,
    });
    assert_eq!(serde_json::to_value(&super_partition).unwrap(), legacy);
    assert_eq!(
        serde_json::from_value::<SuperPartition>(legacy).unwrap(),
        super_partition
    );
}

#[test]
fn vabc_super_partition_roundtrips_json_for_cow_v2_cow_v3_and_disabled() {
    let cow_v2 = SuperPartition {
        groups: vec![SuperGroup {
            name: SuperGroupName::from_str("qti_dynamic_partitions").unwrap(),
            size: 7_512_998_464,
            partitions: vec![vendor()],
        }],
        snapshots: true,
        compression: Some(SnapshotCompression {
            enabled: Some(true),
            compression_param: Some("gz".to_owned()),
            cow_version: Some(2),
            feature_set: None,
            compression_factor: Some(4096),
            disable_ublk: Some(true),
            partitions: BTreeMap::from([(
                vendor(),
                CowEstimate {
                    cow_size: Some(593_939_936),
                    op_count_max: None,
                },
            )]),
        }),
    };
    let cow_v2_json = json!({
        "groups": [{"name": "qti_dynamic_partitions", "size": 7_512_998_464_u64, "partitions": ["vendor"]}],
        "snapshots": true,
        "compression": {
            "enabled": true,
            "compression_param": "gz",
            "cow_version": 2,
            "compression_factor": 4096,
            "disable_ublk": true,
            "partitions": {
                "vendor": {"cow_size": 593_939_936},
            },
        },
    });
    assert_eq!(serde_json::to_value(&cow_v2).unwrap(), cow_v2_json);
    assert_eq!(
        serde_json::from_value::<SuperPartition>(cow_v2_json).unwrap(),
        cow_v2
    );

    let cow_v3 = SuperPartition {
        compression: Some(SnapshotCompression {
            enabled: Some(true),
            compression_param: Some("zstd,3".to_owned()),
            cow_version: Some(3),
            feature_set: Some(SnapshotCompressionFeatures {
                threaded: Some(true),
                batch_writes: Some(false),
            }),
            compression_factor: Some(65_536),
            disable_ublk: None,
            partitions: BTreeMap::from([(
                vendor(),
                CowEstimate {
                    cow_size: Some(400_000_000),
                    op_count_max: Some(128),
                },
            )]),
        }),
        ..cow_v2.clone()
    };
    let cow_v3_roundtrip: SuperPartition =
        serde_json::from_str(&serde_json::to_string(&cow_v3).unwrap()).unwrap();
    assert_eq!(cow_v3_roundtrip, cow_v3);

    let disabled = SuperPartition {
        compression: Some(SnapshotCompression {
            enabled: Some(false),
            compression_param: Some(String::new()),
            ..SnapshotCompression::default()
        }),
        ..cow_v2
    };
    let disabled_json = serde_json::to_value(&disabled).unwrap();
    assert_eq!(
        disabled_json["compression"],
        json!({"enabled": false, "compression_param": ""})
    );
    assert_eq!(
        serde_json::from_value::<SuperPartition>(disabled_json).unwrap(),
        disabled
    );
}

fn release_json_with_compression(
    format: u32,
    compression: Option<serde_json::Value>,
) -> serde_json::Value {
    let mut super_partition = json!({
        "groups": [{"name": "main", "size": 8192, "partitions": ["vendor", "system"]}],
        "snapshots": true,
    });
    if let Some(compression) = compression {
        super_partition["compression"] = compression;
    }
    let signatures_len = 3_u64;
    let metadata_size = 100_u64;
    let metadata_file_size = metadata_size + signatures_len;
    let images_size = 4096_u64 + 4096_u64;
    json!({
        "format": format,
        "device": "device",
        "build": "build",
        "requirements": [],
        "sources": [],
        "images": {
            "vendor": {"kind": "shipped", "sha256": digest(), "size": 4096},
            "boot": {"kind": "shipped", "sha256": digest(), "size": 4096},
        },
        "install": [],
        "package": {
            "facts": {
                "build": {
                    "device": "device",
                    "fingerprint": "maker/device/device:17/CP2A/1:user/release-keys",
                    "incremental": "1",
                    "sdk_level": 37,
                    "security_patch_level": "2026-11-01",
                    "timestamp": 0,
                },
                "super_partition": super_partition,
                "ota_certificate": CERTIFICATE,
            },
            "partitions": {
                "vendor": [],
                "boot": [],
            },
            "payload_crc32": 0,
            "signatures": {"metadata": "AQID", "payload": "AQID", "whole_file": "AQID"},
            "sha256": digest(),
            "size": 1,
            "uncompressed_payload": {
                "metadata_file": {"sha256": digest(), "size": metadata_file_size},
                "metadata_size": metadata_size,
                "signatures": "AQID",
                "sha256": digest(),
                "size": metadata_file_size + images_size + signatures_len,
            },
        },
    })
}

#[test]
fn format_5_accepts_release_with_and_without_snapshot_compression() {
    let without = release_json_with_compression(5, None).to_string();
    let release = Release::from_json(&without).unwrap();
    assert_eq!(release.parts().format, FormatVersion::V5);

    let with = release_json_with_compression(
        5,
        Some(json!({
            "enabled": true,
            "compression_param": "gz",
            "cow_version": 2,
            "compression_factor": 4096,
            "partitions": {
                "vendor": {"cow_size": 1024},
            },
        })),
    )
    .to_string();
    let release = Release::from_json(&with).unwrap();
    let reparsed = Release::from_json(&release.to_json().unwrap()).unwrap();
    assert_eq!(reparsed, release);
}

#[test]
fn snapshot_compression_in_format_before_5_is_refused() {
    let text = release_json_with_compression(4, Some(json!({"enabled": true}))).to_string();
    let refused = Release::from_json(&text).err();
    assert!(
        matches!(
            refused,
            Some(ReleaseError::SnapshotCompressionInOlderFormat {
                format: FormatVersion::V4,
            })
        ),
        "{refused:?}"
    );
}

#[test]
fn empty_snapshot_compression_is_refused() {
    let text = release_json_with_compression(5, Some(json!({}))).to_string();
    let refused = Release::from_json(&text).err();
    assert!(
        matches!(
            refused,
            Some(ReleaseError::SnapshotCompression(
                SnapshotCompressionFault::Empty
            ))
        ),
        "{refused:?}"
    );
}

#[test]
fn snapshot_compression_with_empty_partition_estimate_is_refused() {
    let text = release_json_with_compression(
        5,
        Some(json!({
            "enabled": true,
            "partitions": {"vendor": {}},
        })),
    )
    .to_string();
    let refused = Release::from_json(&text).err();
    assert!(
        matches!(
            &refused,
            Some(ReleaseError::SnapshotCompression(
                SnapshotCompressionFault::EmptyEstimate { partition }
            )) if *partition == vendor()
        ),
        "{refused:?}"
    );
}

#[test]
fn snapshot_compression_for_partition_outside_super_is_refused() {
    let boot = PartitionName::from_str("boot").unwrap();
    let text = release_json_with_compression(
        5,
        Some(json!({
            "enabled": true,
            "partitions": {"boot": {"cow_size": 1024}},
        })),
    )
    .to_string();
    let refused = Release::from_json(&text).err();
    assert!(
        matches!(
            &refused,
            Some(ReleaseError::SnapshotCompression(
                SnapshotCompressionFault::NotInSuper { partition }
            )) if *partition == boot
        ),
        "{refused:?}"
    );
}

#[test]
fn snapshot_compression_for_partition_outside_payload_is_refused() {
    let system = PartitionName::from_str("system").unwrap();
    let text = release_json_with_compression(
        5,
        Some(json!({
            "enabled": true,
            "partitions": {"system": {"cow_size": 1024}},
        })),
    )
    .to_string();
    let refused = Release::from_json(&text).err();
    assert!(
        matches!(
            &refused,
            Some(ReleaseError::SnapshotCompression(
                SnapshotCompressionFault::NotInPayload { partition }
            )) if *partition == system
        ),
        "{refused:?}"
    );
}
