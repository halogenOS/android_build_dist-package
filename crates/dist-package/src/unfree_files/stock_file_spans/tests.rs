// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::str::FromStr;

use byte_io::{READ_PIECE_LEN, Scratch, VecBody};
use fs_read::Entry;
use release::{ImagePath, PartitionName, StockSpan};
use serde_json::{Value, json};
use sha256::Sha256Digest;

use super::StockFileSpansError;
use crate::dist_folder::DistFolder;
use crate::image_contents::describe_image;
use crate::unfree_files::{UnfreeFiles, UnfreeOrigin};

const PART_ADDRESS: &str = "https://github.com/maker/firmware/releases/download/v1";
const ARCHIVE_PATH: &str = "vendor/etc/display/panel.json";
const PACKAGE_PATH: &str = "vendor/etc/wifi/config.ini";
const CONTENT: &[u8] = b"the bytes of a stock file";

struct TempFolder(PathBuf);

impl TempFolder {
    fn new(test: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "dist-package-stock-file-spans-{}-{test}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempFolder {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn part_digests() -> [Sha256Digest; 2] {
    [Sha256Digest::of(b"part 1"), Sha256Digest::of(b"part 2")]
}

fn content_digest() -> Sha256Digest {
    Sha256Digest::of(CONTENT)
}

fn unfree_files(tree: &Path) -> UnfreeFiles {
    let [first, second] = part_digests();
    let file = |partition_path: &str, source: &str, source_path: &str| {
        json!({
            "partition": "vendor",
            "path": partition_path,
            "tree": tree,
            "source": source,
            "source_path": source_path,
            "source_sha256": content_digest(),
            "installed_sha256": content_digest(),
        })
    };
    let document = json!({
        "format": 3,
        "sources": [{
            "name": "logical",
            "image_archive": {"parts": [
                {"url": format!("{PART_ADDRESS}/logical.7z.001"), "sha256": first, "size": 2000},
                {"url": format!("{PART_ADDRESS}/logical.7z.002"), "sha256": second, "size": 600},
            ]},
        }, {
            "name": "package",
            "archive": {"url": format!("{PART_ADDRESS}/ota.zip"), "sha256": first, "size": 900},
        }],
        "files": [
            file("etc/display/panel.json", "logical", ARCHIVE_PATH),
            file("etc/display/panel-copy.json", "logical", ARCHIVE_PATH),
            file("etc/wifi/config.ini", "package", PACKAGE_PATH),
        ],
    });
    UnfreeFiles::from_json(&document.to_string()).unwrap()
}

fn spanned_file(path: &str, sha256: Sha256Digest) -> Value {
    json!({"path": path, "sha256": sha256, "inode": 23071, "start": 4096, "end": 8191})
}

fn spans_document(parts: &[Sha256Digest], files: &[Value]) -> String {
    json!({"format": 1, "archives": [{"parts": parts, "files": files}]}).to_string()
}

fn listed_spans() -> String {
    spans_document(
        &part_digests(),
        &[spanned_file(ARCHIVE_PATH, content_digest())],
    )
}

fn expected_span() -> StockSpan {
    StockSpan::new(23071, 4096, 8191).unwrap()
}

fn stock_span_at(files: &mut UnfreeFiles, path: &str) -> Option<StockSpan> {
    let vendor = PartitionName::from_str("vendor").unwrap();
    let listed = files
        .take(&vendor, &ImagePath::from_str(path).unwrap())
        .unwrap();
    match listed.origin {
        UnfreeOrigin::Stock { stock_span, .. } => stock_span,
        UnfreeOrigin::Git { .. } => panic!("{path} is not a stock file"),
    }
}

fn refusal(spans: &str) -> StockFileSpansError {
    unfree_files(Path::new("tree"))
        .attach_spans_of(spans)
        .unwrap_err()
}

#[test]
fn each_stock_file_of_an_image_archive_gets_the_span_of_its_source_and_path() {
    let mut files = unfree_files(Path::new("tree"));
    files.attach_spans_of(&listed_spans()).unwrap();

    assert_eq!(
        stock_span_at(&mut files, "etc/display/panel.json"),
        Some(expected_span())
    );
    assert_eq!(
        stock_span_at(&mut files, "etc/display/panel-copy.json"),
        Some(expected_span())
    );
    assert_eq!(stock_span_at(&mut files, "etc/wifi/config.ini"), None);
}

#[test]
fn without_a_spans_file_no_stock_file_has_a_span() {
    let mut files = unfree_files(Path::new("tree"));

    assert_eq!(stock_span_at(&mut files, "etc/display/panel.json"), None);
}

#[test]
fn a_span_arrives_in_the_stock_file_of_the_manifest() {
    let folder = TempFolder::new("manifest");
    let tree = folder.0.join("panel.json");
    fs::write(&tree, CONTENT).unwrap();
    let mut files = unfree_files(&tree);
    files.attach_spans_of(&listed_spans()).unwrap();
    let dist = DistFolder::create(&folder.0.join("dist")).unwrap();
    let entries = [(
        "etc/display/panel.json".to_owned(),
        Entry::File {
            body: Rc::new(VecBody::new(CONTENT.to_vec())),
        },
    )];
    let vendor = PartitionName::from_str("vendor").unwrap();

    let contents = describe_image(
        &vendor,
        &entries,
        &mut files,
        &dist,
        &mut Scratch::new(READ_PIECE_LEN),
    )
    .unwrap();

    let content = &contents.unfree[&ImagePath::from_str("etc/display/panel.json").unwrap()];
    assert_eq!(
        serde_json::to_value(&content.content).unwrap()["stock_span"],
        json!({"inode": 23071, "start": 4096, "end": 8191})
    );
}

#[test]
fn a_span_whose_sha256_differs_from_the_listed_stock_file_is_refused() {
    let other = Sha256Digest::of(b"other bytes");
    let refused = refusal(&spans_document(
        &part_digests(),
        &[spanned_file(ARCHIVE_PATH, other)],
    ));

    assert!(
        matches!(
            &refused,
            StockFileSpansError::Sha256Differs { path, listed, spanned }
                if path.as_str() == ARCHIVE_PATH && *listed == content_digest() && *spanned == other
        ),
        "{refused:?}"
    );
}

#[test]
fn the_refusal_names_the_spans_file_the_source_path_and_both_digests() {
    let folder = TempFolder::new("refusal");
    let spans = folder.0.join("stock-file-spans.json");
    let other = Sha256Digest::of(b"other bytes");
    fs::write(
        &spans,
        spans_document(&part_digests(), &[spanned_file(ARCHIVE_PATH, other)]),
    )
    .unwrap();

    let message = unfree_files(Path::new("tree"))
        .attach_spans(&spans)
        .unwrap_err()
        .to_string();

    for named in [
        spans.display().to_string(),
        ARCHIVE_PATH.to_owned(),
        other.to_string(),
        content_digest().to_string(),
    ] {
        assert!(message.contains(&named), "{message} does not name {named}");
    }
}

#[test]
fn a_stock_file_of_an_image_archive_without_a_span_is_refused() {
    let refused = refusal(&spans_document(&part_digests(), &[]));

    assert!(
        matches!(&refused, StockFileSpansError::SpanMissing { path } if path.as_str() == ARCHIVE_PATH),
        "{refused:?}"
    );
}

#[test]
fn a_span_that_names_no_listed_file_is_refused() {
    let unlisted = "vendor/etc/unlisted.json";
    let in_listed_archive = refusal(&spans_document(
        &part_digests(),
        &[
            spanned_file(ARCHIVE_PATH, content_digest()),
            spanned_file(unlisted, content_digest()),
        ],
    ));
    let in_other_archive = refusal(
        &json!({"format": 1, "archives": [
            {"parts": part_digests(), "files": [spanned_file(ARCHIVE_PATH, content_digest())]},
            {"parts": [Sha256Digest::of(b"other part")], "files": [spanned_file(ARCHIVE_PATH, content_digest())]},
        ]})
        .to_string(),
    );

    for (refused, path) in [
        (in_listed_archive, unlisted),
        (in_other_archive, ARCHIVE_PATH),
    ] {
        assert!(
            matches!(&refused, StockFileSpansError::SpanOfUnlistedFile { path: named } if named.as_str() == path),
            "{refused:?}"
        );
    }
}

#[test]
fn a_file_listed_twice_in_one_archive_is_refused() {
    let file = spanned_file(ARCHIVE_PATH, content_digest());
    let refused = refusal(&spans_document(&part_digests(), &[file.clone(), file]));

    assert!(
        matches!(&refused, StockFileSpansError::DuplicateSpan { path } if path.as_str() == ARCHIVE_PATH),
        "{refused:?}"
    );
}

#[test]
fn a_span_that_ends_before_its_start_is_refused() {
    let mut file = spanned_file(ARCHIVE_PATH, content_digest());
    file["end"] = json!(4095);
    let refused = refusal(&spans_document(&part_digests(), &[file]));

    assert!(
        matches!(&refused, StockFileSpansError::SpanEndsBeforeStart { path, .. } if path.as_str() == ARCHIVE_PATH),
        "{refused:?}"
    );
}

#[test]
fn a_spans_file_of_another_format_is_refused() {
    let refused = refusal(&json!({"format": 2, "archives": []}).to_string());

    assert!(
        matches!(refused, StockFileSpansError::Json(_)),
        "{refused:?}"
    );
}
