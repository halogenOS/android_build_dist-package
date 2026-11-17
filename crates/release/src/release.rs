// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-or-later

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::str::FromStr;

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use sha256::Sha256Digest;

use crate::format_version::read_document;
use crate::{
    ChunkOperation, Content, Delta, DeltaFault, Edit, FetchedFile, FormatVersion, GitCommit,
    ImagePath, Origin, Package, PartitionName, ReleaseError, ReleaseName, RepositoryName,
    RepositoryPath, SourceBlob, SourceChange, SourceIndex, StockFirmware,
};

const RAW_CONTENT_PREFIX: &str = "https://raw.githubusercontent.com/";

const LFS_CONTENT_PREFIX: &str = "https://media.githubusercontent.com/media/";

const PATH_NAME: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~')
    .remove(b'!')
    .remove(b'$')
    .remove(b'&')
    .remove(b'\'')
    .remove(b'(')
    .remove(b')')
    .remove(b'*')
    .remove(b'+')
    .remove(b',')
    .remove(b';')
    .remove(b'=')
    .remove(b':')
    .remove(b'@');

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseParts {
    pub format: FormatVersion,
    pub device: ReleaseName,
    pub build: ReleaseName,
    pub requirements: Vec<Requirement>,
    pub sources: Vec<Source>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stock_firmware: Option<StockFirmware>,
    pub images: BTreeMap<PartitionName, Image>,
    pub install: Vec<Step>,
    pub package: Package,
}

impl ReleaseParts {
    #[must_use]
    pub fn has_stock_content(&self) -> bool {
        self.images
            .values()
            .filter_map(Image::built)
            .flat_map(|image| image.unfree_files.values())
            .any(|content| matches!(content, Content::Stock { .. }))
    }

    #[must_use]
    pub fn is_slotted(&self, partition: &PartitionName) -> bool {
        self.package.partitions.contains_key(partition)
    }

    #[must_use]
    pub fn accepts_product(&self, product: &str) -> bool {
        self.requirements.iter().any(|requirement| {
            requirement.variable == RequiredVariable::Product
                && requirement.values.iter().any(|value| value == product)
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(try_from = "String", into = "&'static str")]
pub enum RequiredVariable {
    Product,
    VersionBootloader,
    VersionBaseband,
}

impl RequiredVariable {
    const ALL: [Self; 3] = [
        Self::Product,
        Self::VersionBootloader,
        Self::VersionBaseband,
    ];

    #[must_use]
    pub fn getvar_name(self) -> &'static str {
        match self {
            Self::Product => "product",
            Self::VersionBootloader => "version-bootloader",
            Self::VersionBaseband => "version-baseband",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnknownVariable(pub String);

impl fmt::Display for UnknownVariable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:?} is not a variable that a release can require",
            self.0
        )
    }
}

impl Error for UnknownVariable {}

impl FromStr for RequiredVariable {
    type Err = UnknownVariable;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|variable| variable.getvar_name() == name)
            .ok_or_else(|| UnknownVariable(name.to_owned()))
    }
}

impl TryFrom<String> for RequiredVariable {
    type Error = UnknownVariable;

    fn try_from(name: String) -> Result<Self, Self::Error> {
        name.parse()
    }
}

impl From<RequiredVariable> for &'static str {
    fn from(variable: RequiredVariable) -> Self {
        variable.getvar_name()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Requirement {
    pub variable: RequiredVariable,
    pub values: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub repository: RepositoryName,
    pub commit: GitCommit,
}

impl Ord for Source {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.repository
            .cmp(&other.repository)
            .then_with(|| self.commit.cmp(&other.commit))
    }
}

impl PartialOrd for Source {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Source {
    #[must_use]
    pub fn address(&self, path: &RepositoryPath) -> String {
        self.address_with_prefix(RAW_CONTENT_PREFIX, path)
    }

    #[must_use]
    pub fn lfs_address(&self, path: &RepositoryPath) -> String {
        self.address_with_prefix(LFS_CONTENT_PREFIX, path)
    }

    #[must_use]
    pub fn commit_address(&self) -> String {
        self.commit_address_with_prefix(RAW_CONTENT_PREFIX)
    }

    #[must_use]
    pub fn lfs_commit_address(&self) -> String {
        self.commit_address_with_prefix(LFS_CONTENT_PREFIX)
    }

    fn commit_address_with_prefix(&self, prefix: &str) -> String {
        format!("{prefix}{}/{}/", self.repository, self.commit)
    }

    fn address_with_prefix(&self, prefix: &str, path: &RepositoryPath) -> String {
        let path = path
            .names()
            .map(|name| utf8_percent_encode(name, PATH_NAME).to_string())
            .collect::<Vec<_>>()
            .join("/");
        format!("{}{path}", self.commit_address_with_prefix(prefix))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Image {
    Shipped { sha256: Sha256Digest, size: u64 },
    Built(BuiltImage),
    Fetched { blob: SourceBlob },
}

impl Image {
    #[must_use]
    pub fn size(&self) -> u64 {
        match self {
            Self::Shipped { size, .. }
            | Self::Built(BuiltImage { size, .. })
            | Self::Fetched {
                blob: SourceBlob { size, .. },
            } => *size,
        }
    }

    #[must_use]
    pub fn sha256(&self) -> Sha256Digest {
        match self {
            Self::Shipped { sha256, .. }
            | Self::Built(BuiltImage { sha256, .. })
            | Self::Fetched {
                blob: SourceBlob { sha256, .. },
            } => *sha256,
        }
    }

    #[must_use]
    pub fn built(&self) -> Option<&BuiltImage> {
        match self {
            Self::Built(built) => Some(built),
            Self::Shipped { .. } | Self::Fetched { .. } => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BuiltImage {
    pub size: u64,
    pub sha256: Sha256Digest,
    pub free_bytes: WrittenImage,
    pub unfree_files: BTreeMap<ImagePath, Content>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WrittenImage {
    pub sha256: Sha256Digest,
    pub size: u64,
}

impl BuiltImage {
    #[must_use]
    pub fn free_bytes_file<'a>(&self, partition: &'a PartitionName) -> FetchedFile<'a> {
        FetchedFile {
            origin: Origin::FreeBytes { partition },
            sha256: self.free_bytes.sha256,
            size: self.free_bytes.size,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "step", rename_all = "snake_case", deny_unknown_fields)]
pub enum Step {
    Flash {
        partition: PartitionName,
        logical: bool,
    },
    RebootFastboot,
    UpdateSuper {
        super_device: PartitionName,
        sha256: Sha256Digest,
        size: u64,
    },
    Erase {
        partition: PartitionName,
        if_wipe: bool,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Release(ReleaseParts);

impl Release {
    pub fn new(parts: ReleaseParts) -> Result<Self, ReleaseError> {
        for (partition, image) in &parts.images {
            match image {
                Image::Built(built) => check_built_image(&parts, partition, built)?,
                Image::Fetched { blob } if blob.source.0 >= parts.sources.len() => {
                    return Err(ReleaseError::ImageSourceMissing {
                        partition: partition.clone(),
                        index: blob.source,
                        sources: parts.sources.len(),
                    });
                }
                Image::Shipped { .. } | Image::Fetched { .. } => {}
            }
        }
        for step in &parts.install {
            check_step(&parts, step)?;
        }
        if let Some(partition) = parts
            .package
            .partitions
            .keys()
            .find(|partition| !parts.images.contains_key(*partition))
        {
            return Err(ReleaseError::PayloadImageMissing {
                partition: partition.clone(),
            });
        }
        match &parts.stock_firmware {
            Some(_) if !parts.has_stock_content() => return Err(ReleaseError::StockFirmwareUnused),
            Some(StockFirmware::ImageArchive {
                parts: archive_parts,
            }) if archive_parts.is_empty() => {
                return Err(ReleaseError::ImageArchiveWithoutParts);
            }
            Some(StockFirmware::OtaPackage(_) | StockFirmware::ImageArchive { .. }) | None => {}
        }
        if total_length(&parts).is_none() {
            return Err(ReleaseError::TooLarge);
        }
        Ok(Self(parts))
    }

    pub fn from_json(text: &str) -> Result<Self, ReleaseError> {
        Self::new(read_document(text)?)
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(&self.0)
    }

    #[must_use]
    pub fn parts(&self) -> &ReleaseParts {
        &self.0
    }
}

pub fn payload_images<'a, T>(
    images: &'a BTreeMap<PartitionName, T>,
    partitions: &'a BTreeMap<PartitionName, Vec<ChunkOperation>>,
) -> impl Iterator<Item = (&'a PartitionName, &'a T)> {
    images
        .iter()
        .filter(|(partition, _)| partitions.contains_key(*partition))
}

fn total_length(parts: &ReleaseParts) -> Option<u64> {
    let images = parts.images.values().map(Image::size);
    let super_layouts = parts.install.iter().filter_map(|step| match step {
        Step::UpdateSuper { size, .. } => Some(*size),
        Step::Flash { .. } | Step::RebootFastboot | Step::Erase { .. } => None,
    });
    let built = parts.images.values().filter_map(Image::built);
    let free_bytes = built.clone().map(|image| image.free_bytes.size);
    let contents = built
        .flat_map(|image| image.unfree_files.values())
        .flat_map(content_lengths);
    let operation_data = parts
        .package
        .partitions
        .values()
        .flatten()
        .map(|operation| operation.size);
    images
        .chain(super_layouts)
        .chain(free_bytes)
        .chain(contents)
        .chain(operation_data)
        .chain([parts.package.size])
        .try_fold(0u64, u64::checked_add)
}

fn content_lengths(content: &Content) -> impl Iterator<Item = u64> {
    let result = match content {
        Content::Stock { size, .. } => *size,
        Content::Changed { change, .. } => change_length(change),
        Content::Fetched { .. } => 0,
    };
    content
        .fetched_files()
        .map(|file| file.size)
        .chain(content.edit().map(|edit| edit.size))
        .chain([result])
}

fn change_length(change: &SourceChange) -> u64 {
    match change {
        SourceChange::SignatureCut { signature, .. } => signature.as_bytes().len() as u64,
        SourceChange::DexImport { size } => *size,
        SourceChange::AppImport { offset, signature } => offset + signature.as_bytes().len() as u64,
    }
}

fn check_step(parts: &ReleaseParts, step: &Step) -> Result<(), ReleaseError> {
    let super_partition = parts.package.facts.super_partition.as_ref();
    let lies_in_super = |partition| {
        super_partition.is_some_and(|super_partition| super_partition.contains(partition))
    };
    match step {
        Step::Flash { partition, .. } if !parts.images.contains_key(partition) => {
            Err(ReleaseError::FlashedImageMissing {
                partition: partition.clone(),
            })
        }
        Step::Flash {
            partition, logical, ..
        } if *logical != lies_in_super(partition) => Err(ReleaseError::LogicalMismatch {
            partition: partition.clone(),
            logical: *logical,
        }),
        Step::UpdateSuper { .. } if super_partition.is_none() => {
            Err(ReleaseError::UpdateSuperWithoutSuper)
        }
        Step::Flash { .. }
        | Step::RebootFastboot
        | Step::UpdateSuper { .. }
        | Step::Erase { .. } => Ok(()),
    }
}

fn check_built_image(
    parts: &ReleaseParts,
    partition: &PartitionName,
    built: &BuiltImage,
) -> Result<(), ReleaseError> {
    for (path, content) in &built.unfree_files {
        check_content(parts, content).map_err(|fault| ReleaseError::Content {
            partition: partition.clone(),
            path: path.clone(),
            fault,
        })?;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContentFault {
    SourceMissing { index: SourceIndex, sources: usize },
    SignatureOutsideBlob { offset: u64, blob_size: u64 },
    StockFirmwareMissing,
    Delta(DeltaFault),
}

fn check_content(parts: &ReleaseParts, content: &Content) -> Result<(), ContentFault> {
    if let Some(Edit {
        delta: Delta::Inline { pieces },
        size,
        ..
    }) = content.edit()
    {
        pieces
            .check(content.fetched_file().size, *size)
            .map_err(ContentFault::Delta)?;
    }
    match content {
        Content::Fetched { blob, .. } | Content::Changed { blob, .. }
            if blob.source.0 >= parts.sources.len() =>
        {
            Err(ContentFault::SourceMissing {
                index: blob.source,
                sources: parts.sources.len(),
            })
        }
        Content::Changed {
            blob,
            change: SourceChange::SignatureCut { offset, .. },
            ..
        } if *offset == 0 || *offset > blob.size => Err(ContentFault::SignatureOutsideBlob {
            offset: *offset,
            blob_size: blob.size,
        }),
        Content::Stock { .. } if parts.stock_firmware.is_none() => {
            Err(ContentFault::StockFirmwareMissing)
        }
        Content::Fetched { .. } | Content::Changed { .. } | Content::Stock { .. } => Ok(()),
    }
}
