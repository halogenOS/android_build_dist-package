// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

//! A document of format 1, read and converted to the model of format 2. Format 1 listed git
//! repositories as sources and at most one stock firmware apart from them, which every stock file
//! came from. The conversion lists that firmware after the repositories.

use std::collections::BTreeMap;

use blob_fixups::Fixup;
use serde::Deserialize;
use serde::de::IgnoredAny;
use sha256::Sha256Digest;

use crate::{
    BuiltImage, Content, Edit, FormatVersion, GitRepository, Image, ImagePath, Package,
    PartitionName, ReleaseName, ReleaseParts, Requirement, Source, SourceBlob, SourceChange,
    SourceIndex, Step, StockPackage, WrittenImage,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReleasePartsV1 {
    #[serde(rename = "format")]
    _format: IgnoredAny,
    device: ReleaseName,
    build: ReleaseName,
    requirements: Vec<Requirement>,
    sources: Vec<GitRepository>,
    #[serde(default)]
    stock_firmware: Option<StockFirmwareV1>,
    images: BTreeMap<PartitionName, ImageV1>,
    install: Vec<Step>,
    package: Package,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum StockFirmwareV1 {
    OtaPackage(StockPackage),
    ImageArchive { parts: Vec<StockPackage> },
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ImageV1 {
    Shipped { sha256: Sha256Digest, size: u64 },
    Built(BuiltImageV1),
    Fetched { blob: SourceBlob },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BuiltImageV1 {
    size: u64,
    sha256: Sha256Digest,
    free_bytes: WrittenImage,
    unfree_files: BTreeMap<ImagePath, ContentV1>,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ContentV1 {
    Fetched {
        blob: SourceBlob,
        #[serde(default)]
        edit: Option<Edit>,
    },
    Changed {
        blob: SourceBlob,
        #[serde(default)]
        edit: Option<Edit>,
        change: SourceChange,
        sha256: Sha256Digest,
    },
    Stock {
        partition: PartitionName,
        path: ImagePath,
        stock_sha256: Sha256Digest,
        stock_size: u64,
        #[serde(default)]
        edit: Option<Edit>,
        #[serde(default)]
        fixups: Vec<Fixup>,
        sha256: Sha256Digest,
        size: u64,
    },
}

impl From<ReleasePartsV1> for ReleaseParts {
    fn from(v1: ReleasePartsV1) -> Self {
        let mut sources: Vec<Source> = v1.sources.into_iter().map(Source::Git).collect();
        // A stock file of a document without a stock firmware names a source that the release
        // does not list, which the check of the release reports.
        let stock_firmware = SourceIndex(sources.len());
        sources.extend(v1.stock_firmware.map(|firmware| match firmware {
            StockFirmwareV1::OtaPackage(package) => Source::OtaPackage(package),
            StockFirmwareV1::ImageArchive { parts } => Source::ImageArchive { parts },
        }));
        Self {
            format: FormatVersion::V2,
            device: v1.device,
            build: v1.build,
            requirements: v1.requirements,
            sources,
            images: v1
                .images
                .into_iter()
                .map(|(partition, image)| (partition, image.converted(stock_firmware)))
                .collect(),
            install: v1.install,
            package: v1.package,
        }
    }
}

impl ImageV1 {
    fn converted(self, stock_firmware: SourceIndex) -> Image {
        match self {
            Self::Shipped { sha256, size } => Image::Shipped { sha256, size },
            Self::Fetched { blob } => Image::Fetched { blob },
            Self::Built(built) => Image::Built(BuiltImage {
                size: built.size,
                sha256: built.sha256,
                free_bytes: built.free_bytes,
                unfree_files: built
                    .unfree_files
                    .into_iter()
                    .map(|(path, content)| (path, content.converted(stock_firmware)))
                    .collect(),
            }),
        }
    }
}

impl ContentV1 {
    fn converted(self, stock_firmware: SourceIndex) -> Content {
        match self {
            Self::Fetched { blob, edit } => Content::Fetched { blob, edit },
            Self::Changed {
                blob,
                edit,
                change,
                sha256,
            } => Content::Changed {
                blob,
                edit,
                change,
                sha256,
            },
            Self::Stock {
                partition,
                path,
                stock_sha256,
                stock_size,
                edit,
                fixups,
                sha256,
                size,
            } => Content::Stock {
                source: stock_firmware,
                partition,
                path,
                stock_sha256,
                stock_size,
                stock_span: None,
                edit,
                fixups,
                change: None,
                sha256,
                size,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::ImageV1;
    use crate::{Content, Image, SourceIndex};

    #[test]
    fn a_stock_file_of_format_1_comes_from_the_firmware_listed_after_the_repositories() {
        let digest = "a".repeat(64);
        let image: ImageV1 = serde_json::from_value(json!({
            "kind": "built",
            "size": 4096,
            "sha256": digest,
            "free_bytes": {"sha256": digest, "size": 5},
            "unfree_files": {"etc/config.ini": {
                "kind": "stock",
                "partition": "vendor",
                "path": "etc/config.ini",
                "stock_sha256": digest,
                "stock_size": 10,
                "sha256": digest,
                "size": 10,
            }},
        }))
        .unwrap();

        let Image::Built(built) = image.converted(SourceIndex(2)) else {
            panic!("a built image of format 1 is not a built image of format 2");
        };
        let content = built.unfree_files.values().next().unwrap();
        assert!(matches!(
            content,
            Content::Stock {
                source: SourceIndex(2),
                ..
            }
        ));
    }
}
