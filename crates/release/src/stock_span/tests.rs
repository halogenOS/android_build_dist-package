// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use serde_json::{Value, json};
use sha256::Sha256Digest;

use super::{SpanEndsBeforeStart, StockSpan};
use crate::{Content, ContentFault, FormatVersion, Release, ReleaseError};

const CERTIFICATE: &str = "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n";
const PART_ADDRESS: &str = "https://github.com/maker/firmware/releases/download/v1/image.7z";
const SIGNATURES: &str = "AQID";

fn digest() -> Sha256Digest {
    Sha256Digest::of(b"a file of the release")
}

fn stock_file() -> Value {
    json!({
        "kind": "stock",
        "source": 0,
        "partition": "vendor",
        "path": "etc/display/panel.json",
        "stock_sha256": digest(),
        "stock_size": 100,
        "sha256": digest(),
        "size": 100,
    })
}

fn stock_file_with_span(span: &Value) -> Value {
    let mut file = stock_file();
    file["stock_span"] = span.clone();
    file
}

fn document(format: u32, stock_file: &Value) -> String {
    json!({
        "format": format,
        "device": "device",
        "build": "build",
        "requirements": [],
        "sources": [{
            "kind": "image_archive",
            "parts": [{
                "file_name": "image.7z",
                "address": PART_ADDRESS,
                "sha256": digest(),
                "size": 1000,
            }],
        }],
        "images": {"vendor": {
            "kind": "built",
            "size": 4096,
            "sha256": digest(),
            "free_bytes": {"sha256": digest(), "size": 5},
            "unfree_files": {"etc/display/panel.json": stock_file},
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
            "signatures": {"metadata": SIGNATURES, "payload": SIGNATURES, "whole_file": SIGNATURES},
            "sha256": digest(),
            "size": 1,
        },
    })
    .to_string()
}

fn span() -> Value {
    json!({"inode": 23071, "start": 1_301_549_056_u64, "end": 1_302_549_504_u64})
}

fn written_back(text: &str) -> Value {
    let release = Release::from_json(text).unwrap();
    serde_json::from_str(&release.to_json().unwrap()).unwrap()
}

fn stock_span_of(release: &Release) -> Option<StockSpan> {
    let content = release
        .parts()
        .images
        .values()
        .next()
        .unwrap()
        .built()
        .unwrap();
    match content.unfree_files.values().next().unwrap() {
        Content::Stock { stock_span, .. } => *stock_span,
        other => panic!("the file is not a stock file: {other:?}"),
    }
}

#[test]
fn a_format_3_document_with_a_stock_span_is_written_back_unchanged() {
    let text = document(3, &stock_file_with_span(&span()));

    assert_eq!(
        stock_span_of(&Release::from_json(&text).unwrap()),
        Some(StockSpan::new(23071, 1_301_549_056, 1_302_549_504).unwrap())
    );
    assert_eq!(
        written_back(&text),
        serde_json::from_str::<Value>(&text).unwrap()
    );
}

#[test]
fn a_format_2_document_reads_without_spans_and_is_written_back_unchanged() {
    let text = document(2, &stock_file());
    let release = Release::from_json(&text).unwrap();

    assert_eq!(release.parts().format, FormatVersion::V2);
    assert_eq!(stock_span_of(&release), None);
    assert_eq!(
        written_back(&text),
        serde_json::from_str::<Value>(&text).unwrap()
    );
}

#[test]
fn a_stock_span_in_a_format_2_document_is_refused() {
    let refused = Release::from_json(&document(2, &stock_file_with_span(&span()))).err();

    assert!(
        matches!(
            refused,
            Some(ReleaseError::Content {
                fault: ContentFault::StockSpanInOlderFormat {
                    format: FormatVersion::V2
                },
                ..
            })
        ),
        "{refused:?}"
    );
}

#[test]
fn an_unknown_field_in_a_stock_span_is_refused() {
    let mut span = span();
    span["size"] = json!(10);
    let refused = Release::from_json(&document(3, &stock_file_with_span(&span))).err();

    let Some(ReleaseError::Json(error)) = refused else {
        panic!("the span with an unknown field is read: {refused:?}");
    };
    assert!(
        error.to_string().contains("unknown field `size`"),
        "{error}"
    );
}

#[test]
fn a_stock_span_that_ends_before_its_start_is_refused() {
    let span = json!({"inode": 12, "start": 4096, "end": 4095});
    let refused = Release::from_json(&document(3, &stock_file_with_span(&span))).err();

    let Some(ReleaseError::Json(error)) = refused else {
        panic!("the span that ends before its start is read: {refused:?}");
    };
    let ends_before_start = SpanEndsBeforeStart {
        start: 4096,
        end: 4095,
    };
    assert!(
        error.to_string().contains(&ends_before_start.to_string()),
        "{error}"
    );
    assert_eq!(StockSpan::new(12, 4096, 4095), Err(ends_before_start));
}

#[test]
fn a_span_of_one_byte_starts_and_ends_at_that_byte() {
    let span = StockSpan::new(12, 4096, 4096).unwrap();

    assert_eq!((span.inode(), span.start(), span.end()), (12, 4096, 4096));
}
