// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use blob_fixups::Fixup;
use byte_io::to_len;
use serde::{Deserialize, Serialize};
use sha256::Sha256Digest;

use crate::{
    Base64Bytes, Delta, Edit, ImagePath, PartitionName, ReleaseFile, RepositoryPath, SourceUse,
    StockSpan,
};

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
#[cfg_attr(feature = "tsify", derive(tsify::Tsify))]
#[serde(transparent)]
pub struct SourceIndex(pub usize);

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "tsify", derive(tsify::Tsify))]
#[serde(deny_unknown_fields)]
pub struct SourceBlob {
    pub source: SourceIndex,
    pub path: RepositoryPath,
    pub sha256: Sha256Digest,
    pub size: u64,
}

impl SourceBlob {
    #[must_use]
    pub fn fetched_file(&self) -> FetchedFile<'_> {
        FetchedFile {
            origin: Origin::Source {
                source: self.source,
                path: &self.path,
            },
            sha256: self.sha256,
            size: self.size,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "tsify", derive(tsify::Tsify))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Content {
    Fetched {
        blob: SourceBlob,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        edit: Option<Edit>,
    },
    Changed {
        blob: SourceBlob,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        edit: Option<Edit>,
        change: SourceChange,
        sha256: Sha256Digest,
    },
    Stock {
        source: SourceIndex,
        partition: PartitionName,
        path: ImagePath,
        stock_sha256: Sha256Digest,
        stock_size: u64,
        /// Where the stock file lies in the image of its stock partition, none when the release
        /// does not list it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stock_span: Option<StockSpan>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        edit: Option<Edit>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        fixups: Vec<Fixup>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        change: Option<StockChange>,
        sha256: Sha256Digest,
        size: u64,
    },
}

/// How the build changed a stock file, with the size of the file that its fixups made, which the
/// change applies to. A stock file without fixups does not list that size: the change applies to
/// the stock file after its edit.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "tsify", derive(tsify::Tsify))]
#[serde(try_from = "ListedStockChange")]
pub struct StockChange {
    // tsify declares a flattened named type as an interface that extends it, which TypeScript
    // refuses for a union. Naming the type here makes tsify declare an intersection.
    #[serde(flatten)]
    #[cfg_attr(feature = "tsify", tsify(type = "ChangeKind"))]
    pub kind: ChangeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_size: Option<u64>,
}

/// A stock change as a release lists it. Releases of format 2 written since cea4f7c and before
/// 6f7af40 list the size of the changed file a second time inside the change, as `size`, and
/// were published. Building them checked that it equals the size of the entry, which stands for
/// it.
#[derive(Deserialize)]
struct ListedStockChange {
    #[serde(flatten)]
    kind: ChangeKind,
    #[serde(default)]
    fixed_size: Option<u64>,
    #[serde(default)]
    size: Option<u64>,
}

impl TryFrom<ListedStockChange> for StockChange {
    type Error = StockChangeListsBothSizes;

    fn try_from(listed: ListedStockChange) -> Result<Self, Self::Error> {
        match (listed.fixed_size, listed.size) {
            (Some(fixed_size), Some(size)) => Err(StockChangeListsBothSizes { fixed_size, size }),
            (fixed_size, Some(_) | None) => Ok(Self {
                kind: listed.kind,
                fixed_size,
            }),
        }
    }
}

/// A stock change that lists both the size after fixups and the size of the changed file, a form
/// that no release was written in.
#[derive(Debug)]
pub struct StockChangeListsBothSizes {
    fixed_size: u64,
    size: u64,
}

impl std::fmt::Display for StockChangeListsBothSizes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the change of a stock file lists both the size after fixups, {}, and the size of \
             the changed file, {}",
            self.fixed_size, self.size
        )
    }
}

impl std::error::Error for StockChangeListsBothSizes {}

/// How the build changed a blob of a git repository, with the size of the file that it made.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "tsify", derive(tsify::Tsify))]
pub struct SourceChange {
    // tsify declares a flattened named type as an interface that extends it, which TypeScript
    // refuses for a union. Naming the type here makes tsify declare an intersection.
    #[serde(flatten)]
    #[cfg_attr(feature = "tsify", tsify(type = "ChangeKind"))]
    pub kind: ChangeKind,
    pub size: u64,
}

/// How the build changed a file that it took from a source.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "tsify", derive(tsify::Tsify))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ChangeKind {
    SignatureCut {
        offset: u64,
        signature: ApkSignature,
    },
    DexImport {},
    AppImport {
        offset: u64,
        signature: ApkSignature,
    },
}

/// The bytes that the signing of an APK wrote. The entries of the APK before `offset` and their
/// entries of the central directory come from the source.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "tsify", derive(tsify::Tsify))]
#[serde(deny_unknown_fields)]
pub struct ApkSignature {
    /// The records that the signer added and the APK signing block, from `offset` to the central
    /// directory.
    pub records_and_block: Signature,
    /// The entries of the central directory for the records that the signer added.
    pub signer_directory_entries: Base64Bytes,
}

impl ApkSignature {
    #[must_use]
    pub fn written_len(&self) -> u64 {
        to_len(
            self.records_and_block.as_bytes().len()
                + self.signer_directory_entries.as_bytes().len(),
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FetchedFile<'a> {
    pub origin: Origin<'a>,
    pub sha256: Sha256Digest,
    pub size: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Origin<'a> {
    Source {
        source: SourceIndex,
        path: &'a RepositoryPath,
    },
    FreeBytes {
        partition: &'a PartitionName,
    },
    Stock {
        source: SourceIndex,
        partition: &'a PartitionName,
        path: &'a ImagePath,
    },
    Delta {
        sha256: &'a Sha256Digest,
    },
    /// The image of `partition`, published whole by the release beside its manifest.
    ShippedImage {
        partition: &'a PartitionName,
    },
    /// The whole image of `partition` in the image archive `source`.
    StockImage {
        source: SourceIndex,
        partition: &'a PartitionName,
    },
    /// The metadata file of the uncompressed payload, which the release publishes beside its
    /// manifest.
    PayloadMetadata,
}

impl<'a> Origin<'a> {
    /// The file published by the release beside its manifest for this origin, none for a file
    /// that comes from a source.
    #[must_use]
    pub fn release_file(self) -> Option<ReleaseFile<'a>> {
        match self {
            Self::FreeBytes { partition } => Some(ReleaseFile::FreeBytes(partition)),
            Self::Delta { sha256 } => Some(ReleaseFile::Delta(sha256)),
            Self::ShippedImage { partition } => Some(ReleaseFile::Image(partition)),
            Self::PayloadMetadata => Some(ReleaseFile::PayloadMetadata),
            Self::Source { .. } | Self::Stock { .. } | Self::StockImage { .. } => None,
        }
    }
}

impl Content {
    /// The source that the file is fetched from, with what is fetched from it.
    #[must_use]
    pub fn source_use(&self) -> (SourceIndex, SourceUse) {
        match self {
            Self::Fetched { blob, .. } | Self::Changed { blob, .. } => {
                (blob.source, SourceUse::GitBlob)
            }
            Self::Stock { source, .. } => (*source, SourceUse::StockFile),
        }
    }

    #[must_use]
    pub fn sha256(&self) -> Sha256Digest {
        match self {
            Self::Fetched { blob, edit } => edit.as_ref().map_or(blob.sha256, |edit| edit.sha256),
            Self::Changed { sha256, .. } | Self::Stock { sha256, .. } => *sha256,
        }
    }

    #[must_use]
    pub fn size(&self) -> u64 {
        match self {
            Self::Fetched { blob, edit } => edit.as_ref().map_or(blob.size, |edit| edit.size),
            Self::Stock { size, .. } => *size,
            Self::Changed { change, .. } => change.size,
        }
    }

    #[must_use]
    pub fn fetched_file(&self) -> FetchedFile<'_> {
        match self {
            Self::Fetched { blob, .. } | Self::Changed { blob, .. } => blob.fetched_file(),
            Self::Stock {
                source,
                partition,
                path,
                stock_sha256,
                stock_size,
                ..
            } => FetchedFile {
                origin: Origin::Stock {
                    source: *source,
                    partition,
                    path,
                },
                sha256: *stock_sha256,
                size: *stock_size,
            },
        }
    }

    #[must_use]
    pub fn edit(&self) -> Option<&Edit> {
        match self {
            Self::Fetched { edit, .. } | Self::Changed { edit, .. } | Self::Stock { edit, .. } => {
                edit.as_ref()
            }
        }
    }

    pub(crate) fn change_kind(&self) -> Option<&ChangeKind> {
        match self {
            Self::Fetched { .. } => None,
            Self::Changed { change, .. } => Some(&change.kind),
            Self::Stock { change, .. } => change.as_ref().map(|change| &change.kind),
        }
    }

    #[must_use]
    pub fn delta_file(&self) -> Option<FetchedFile<'_>> {
        match &self.edit()?.delta {
            Delta::File { sha256, size } => Some(FetchedFile {
                origin: Origin::Delta { sha256 },
                sha256: *sha256,
                size: *size,
            }),
            Delta::Inline { .. } => None,
        }
    }

    pub fn fetched_files(&self) -> impl Iterator<Item = FetchedFile<'_>> {
        [Some(self.fetched_file()), self.delta_file()]
            .into_iter()
            .flatten()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "tsify", derive(tsify::Tsify))]
#[serde(try_from = "Base64Bytes", into = "Base64Bytes")]
pub struct Signature(Base64Bytes);

impl Signature {
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Option<Self> {
        Self::try_from(Base64Bytes::new(bytes)).ok()
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

#[derive(Debug)]
pub struct EmptySignature;

impl std::fmt::Display for EmptySignature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the signature is empty")
    }
}

impl std::error::Error for EmptySignature {}

impl TryFrom<Base64Bytes> for Signature {
    type Error = EmptySignature;

    fn try_from(bytes: Base64Bytes) -> Result<Self, Self::Error> {
        if bytes.as_bytes().is_empty() {
            Err(EmptySignature)
        } else {
            Ok(Self(bytes))
        }
    }
}

impl From<Signature> for Base64Bytes {
    fn from(signature: Signature) -> Self {
        signature.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signature_is_read_and_written_as_canonical_base64() {
        let signature: Signature = serde_json::from_str("\"AQID\"").unwrap();
        assert_eq!(signature.as_bytes(), [1, 2, 3]);
        assert_eq!(serde_json::to_string(&signature).unwrap(), "\"AQID\"");
    }

    #[test]
    fn a_signature_without_bytes_is_refused() {
        assert!(Signature::new(Vec::new()).is_none());
        let error = serde_json::from_str::<Signature>("\"\"").unwrap_err();
        assert!(error.to_string().starts_with("the signature is empty"));
    }

    #[test]
    fn the_change_of_a_blob_carries_the_size_of_the_file_beside_its_kind() {
        let change: SourceChange =
            serde_json::from_str(r#"{"kind": "dex_import", "size": 7}"#).unwrap();
        assert_eq!(
            change,
            SourceChange {
                kind: ChangeKind::DexImport {},
                size: 7,
            }
        );
        let written = serde_json::to_string(&change).unwrap();
        assert_eq!(
            serde_json::from_str::<SourceChange>(&written).unwrap(),
            change
        );
    }

    #[test]
    fn the_change_of_a_blob_with_an_unknown_field_is_refused() {
        let error = serde_json::from_str::<SourceChange>(
            r#"{"kind": "dex_import", "size": 7, "extra": 1}"#,
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("unknown field `extra`"),
            "{error}"
        );
    }

    #[test]
    fn the_change_of_a_stock_file_carries_the_size_after_fixups_beside_its_kind() {
        let change: StockChange =
            serde_json::from_str(r#"{"kind": "dex_import", "fixed_size": 7}"#).unwrap();
        assert_eq!(
            change,
            StockChange {
                kind: ChangeKind::DexImport {},
                fixed_size: Some(7),
            }
        );
        let written = serde_json::to_string(&change).unwrap();
        assert_eq!(
            serde_json::from_str::<StockChange>(&written).unwrap(),
            change
        );
    }

    #[test]
    fn the_change_of_a_stock_file_in_a_published_release_with_its_size_inside_is_read() {
        let change: StockChange =
            serde_json::from_str(r#"{"kind": "dex_import", "size": 7}"#).unwrap();
        assert_eq!(
            change,
            StockChange {
                kind: ChangeKind::DexImport {},
                fixed_size: None,
            }
        );
        assert_eq!(
            serde_json::to_string(&change).unwrap(),
            r#"{"kind":"dex_import"}"#
        );
    }

    #[test]
    fn the_change_of_a_stock_file_with_both_sizes_is_refused() {
        let error = serde_json::from_str::<StockChange>(
            r#"{"kind": "dex_import", "fixed_size": 7, "size": 8}"#,
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("lists both the size after fixups"),
            "{error}"
        );
    }

    #[test]
    fn the_change_of_a_stock_file_with_an_unknown_field_is_refused() {
        let error = serde_json::from_str::<StockChange>(r#"{"kind": "dex_import", "extra": 7}"#)
            .unwrap_err();
        assert!(
            error.to_string().contains("unknown field `extra`"),
            "{error}"
        );
    }

    #[test]
    fn base64_without_its_padding_is_refused() {
        let error = serde_json::from_str::<Signature>("\"AQ\"").unwrap_err();
        assert!(error.to_string().contains("not canonical standard base64"));
    }
}
