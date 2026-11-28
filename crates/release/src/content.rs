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

/// The index of a source in the list of sources of a release, from 0.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
#[cfg_attr(feature = "tsify", derive(tsify::Tsify))]
#[serde(transparent)]
pub struct SourceIndex(pub usize);

/// A blob of a git repository among the sources of a release.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "tsify", derive(tsify::Tsify))]
#[serde(deny_unknown_fields)]
pub struct SourceBlob {
    /// The git repository among the sources of the release.
    pub source: SourceIndex,
    /// The path of the blob in the repository.
    pub path: RepositoryPath,
    /// The SHA-256 of the blob.
    pub sha256: Sha256Digest,
    /// The number of bytes of the blob.
    pub size: u64,
}

impl SourceBlob {
    /// The blob as a file fetched by a phone.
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

/// Where a file of a built image comes from, and what the build did to it.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "tsify", derive(tsify::Tsify))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Content {
    /// A blob of a git repository, as it is or with an edit.
    Fetched {
        /// The blob.
        blob: SourceBlob,
        /// The edit of the blob, none when the file is the blob as it is.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        edit: Option<Edit>,
    },
    /// A blob of a git repository changed by the build.
    Changed {
        /// The blob.
        blob: SourceBlob,
        /// The edit of the blob, which comes before the change.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        edit: Option<Edit>,
        /// How the build changed the blob.
        change: SourceChange,
        /// The SHA-256 of the file made by the change.
        sha256: Sha256Digest,
    },
    /// A file of a stock image, with the edit, the fixups and the change made on it by the
    /// build.
    Stock {
        /// The stock firmware among the sources of the release.
        source: SourceIndex,
        /// The partition of the stock image.
        partition: PartitionName,
        /// The path of the file in the stock image.
        path: ImagePath,
        /// The SHA-256 of the stock file.
        stock_sha256: Sha256Digest,
        /// The number of bytes of the stock file.
        stock_size: u64,
        /// Where the stock file lies in the image of its stock partition, none when the release
        /// does not list it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stock_span: Option<StockSpan>,
        /// The edit of the stock file, which comes first.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        edit: Option<Edit>,
        /// The fixups of extract-utils, made on the edited file in order.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        fixups: Vec<Fixup>,
        /// How the build changed the file after its fixups.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        change: Option<StockChange>,
        /// The SHA-256 of the file in the image.
        sha256: Sha256Digest,
        /// The number of bytes of the file in the image.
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
    /// How the build changed the file.
    // tsify declares a flattened named type as an interface that extends it, which TypeScript
    // rejects for a union. Naming the type here makes tsify declare an intersection.
    #[serde(flatten)]
    #[cfg_attr(feature = "tsify", tsify(type = "ChangeKind"))]
    pub kind: ChangeKind,
    /// The number of bytes of the file made by the fixups.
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
/// never used by a written release.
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
    /// How the build changed the blob.
    // tsify declares a flattened named type as an interface that extends it, which TypeScript
    // rejects for a union. Naming the type here makes tsify declare an intersection.
    #[serde(flatten)]
    #[cfg_attr(feature = "tsify", tsify(type = "ChangeKind"))]
    pub kind: ChangeKind,
    /// The number of bytes of the file made by the change.
    pub size: u64,
}

/// How the build changed a file that it took from a source.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "tsify", derive(tsify::Tsify))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ChangeKind {
    /// An APK signed again by the build: its bytes up to `offset` come from the source, the
    /// signature follows.
    SignatureCut {
        /// The offset at which the bytes written by the signer start.
        offset: u64,
        /// The bytes that the signer wrote.
        signature: ApkSignature,
    },
    /// A jar whose dex files the build stores uncompressed and aligned to 4 bytes.
    DexImport {},
    /// An APK whose entries the build writes again as signapk does, followed by the signature
    /// from `offset`.
    AppImport {
        /// The offset in the installed file at which the bytes written by the signer start.
        offset: u64,
        /// The bytes that the signer wrote.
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
    /// The number of bytes written by the signer: the records and the block, and the entries of the
    /// central directory.
    #[must_use]
    pub fn written_len(&self) -> u64 {
        to_len(
            self.records_and_block.as_bytes().len()
                + self.signer_directory_entries.as_bytes().len(),
        )
    }
}

/// A file fetched by a phone to build an image, with where it comes from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FetchedFile<'a> {
    /// Where the file comes from.
    pub origin: Origin<'a>,
    /// The SHA-256 of the file.
    pub sha256: Sha256Digest,
    /// The number of bytes of the file.
    pub size: u64,
}

/// Where a file fetched by a phone comes from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Origin<'a> {
    /// A blob of a git repository.
    Source {
        /// The git repository among the sources of the release.
        source: SourceIndex,
        /// The path of the blob in the repository.
        path: &'a RepositoryPath,
    },
    /// The free bytes of a built image, which the release publishes beside its manifest.
    FreeBytes {
        /// The partition of the image.
        partition: &'a PartitionName,
    },
    /// A file of a stock image.
    Stock {
        /// The stock firmware among the sources of the release.
        source: SourceIndex,
        /// The partition of the stock image.
        partition: &'a PartitionName,
        /// The path of the file in the stock image.
        path: &'a ImagePath,
    },
    /// A delta file of an edit, which the release publishes beside its manifest.
    Delta {
        /// The SHA-256 of the delta file, used as its file name.
        sha256: &'a Sha256Digest,
    },
    /// The image of `partition`, published whole by the release beside its manifest.
    ShippedImage {
        /// The partition of the image.
        partition: &'a PartitionName,
    },
    /// The whole image of `partition` in the image archive `source`.
    StockImage {
        /// The image archive among the sources of the release.
        source: SourceIndex,
        /// The partition of the image.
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

    /// The SHA-256 of the file in the image.
    #[must_use]
    pub fn sha256(&self) -> Sha256Digest {
        match self {
            Self::Fetched { blob, edit } => edit.as_ref().map_or(blob.sha256, |edit| edit.sha256),
            Self::Changed { sha256, .. } | Self::Stock { sha256, .. } => *sha256,
        }
    }

    /// The number of bytes of the file in the image.
    #[must_use]
    pub fn size(&self) -> u64 {
        match self {
            Self::Fetched { blob, edit } => edit.as_ref().map_or(blob.size, |edit| edit.size),
            Self::Stock { size, .. } => *size,
            Self::Changed { change, .. } => change.size,
        }
    }

    /// The file fetched by a phone for this file: the blob, or the stock file.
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

    /// The edit of the fetched file, none when the build did not edit it.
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

    /// The delta file of the edit, none without an edit or for an edit whose pieces are in the
    /// manifest.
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

    /// The files fetched by a phone for this file: the fetched file, then the delta file of its
    /// edit.
    pub fn fetched_files(&self) -> impl Iterator<Item = FetchedFile<'_>> {
        [Some(self.fetched_file()), self.delta_file()]
            .into_iter()
            .flatten()
    }
}

/// The bytes that the signer of an APK wrote. They are not empty and are written as Base64.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "tsify", derive(tsify::Tsify))]
#[serde(try_from = "Base64Bytes", into = "Base64Bytes")]
pub struct Signature(Base64Bytes);

impl Signature {
    /// The signature of `bytes`, none when `bytes` is empty.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Option<Self> {
        Self::try_from(Base64Bytes::new(bytes)).ok()
    }

    /// The bytes of the signature.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

/// A signature without bytes, which makes a release fail.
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
