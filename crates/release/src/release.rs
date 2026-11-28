// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::{BTreeMap, BTreeSet};

use blob_fixups::Fixup;
use byte_io::to_len;
use serde::{Deserialize, Serialize};
use sha256::Sha256Digest;

use crate::format_version::read_release_parts;
use crate::{
    ChangeKind, ChunkOperation, Content, Delta, DeltaFault, Edit, FetchedFile, FormatVersion,
    GitRepository, ImagePath, Origin, OtherSlotUnwritable, Package, PartitionName, ReleaseError,
    ReleaseName, Requirement, RequirementInOlderFormat, Source, SourceBlob, SourceChange,
    SourceIndex, SourceUse, StockChange, UncompressedPayload,
};

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseParts {
    pub format: FormatVersion,
    pub device: ReleaseName,
    pub build: ReleaseName,
    pub requirements: Vec<Requirement>,
    pub sources: Vec<Source>,
    pub images: BTreeMap<PartitionName, Image>,
    pub install: Vec<Step>,
    pub package: Package,
}

impl ReleaseParts {
    #[must_use]
    pub fn is_slotted(&self, partition: &PartitionName) -> bool {
        self.package.partitions.contains_key(partition)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Image {
    Shipped {
        sha256: Sha256Digest,
        size: u64,
    },
    Built(BuiltImage),
    Fetched {
        blob: SourceBlob,
    },
    /// The whole image of `partition` in the image archive `source`.
    Stock {
        source: SourceIndex,
        partition: PartitionName,
        sha256: Sha256Digest,
        size: u64,
    },
}

impl Image {
    #[must_use]
    pub fn size(&self) -> u64 {
        match self {
            Self::Shipped { size, .. }
            | Self::Built(BuiltImage { size, .. })
            | Self::Fetched {
                blob: SourceBlob { size, .. },
            }
            | Self::Stock { size, .. } => *size,
        }
    }

    #[must_use]
    pub fn sha256(&self) -> Sha256Digest {
        match self {
            Self::Shipped { sha256, .. }
            | Self::Built(BuiltImage { sha256, .. })
            | Self::Fetched {
                blob: SourceBlob { sha256, .. },
            }
            | Self::Stock { sha256, .. } => *sha256,
        }
    }

    #[must_use]
    pub fn built(&self) -> Option<&BuiltImage> {
        match self {
            Self::Built(built) => Some(built),
            Self::Shipped { .. } | Self::Fetched { .. } | Self::Stock { .. } => None,
        }
    }

    /// How a phone gets the bytes of the image.
    #[must_use]
    pub fn delivery(&self) -> ImageDelivery<'_> {
        match self {
            Self::Shipped { .. } | Self::Fetched { .. } => ImageDelivery::Streamed,
            Self::Built(built) => ImageDelivery::Built(built),
            Self::Stock { .. } => ImageDelivery::Waited,
        }
    }

    /// The files from which the image of `partition` is made: the image itself when it is fetched
    /// whole, the files of its build otherwise.
    pub fn pieces<'a>(
        &'a self,
        partition: &'a PartitionName,
    ) -> impl Iterator<Item = FetchedFile<'a>> {
        let whole = |origin| FetchedFile {
            origin,
            sha256: self.sha256(),
            size: self.size(),
        };
        let whole = match self {
            Self::Shipped { .. } => Some(whole(Origin::ShippedImage { partition })),
            Self::Fetched { blob } => Some(blob.fetched_file()),
            Self::Stock { source, .. } => Some(whole(Origin::StockImage {
                source: *source,
                partition,
            })),
            Self::Built(_) => None,
        };
        let built = self
            .built()
            .into_iter()
            .flat_map(move |built| built.fetched_files(partition));
        whole.into_iter().chain(built)
    }

    /// Each source that the image or a file in it is fetched from, with what is fetched from it.
    pub fn source_uses(&self) -> impl Iterator<Item = (SourceIndex, SourceUse)> {
        let whole = match self {
            Self::Fetched { blob } => Some((blob.source, SourceUse::GitBlob)),
            Self::Stock { source, .. } => Some((*source, SourceUse::WholeImage)),
            Self::Shipped { .. } | Self::Built(_) => None,
        };
        let contents = self
            .built()
            .into_iter()
            .flat_map(|built| built.unfree_files.values().map(Content::source_use));
        whole.into_iter().chain(contents)
    }
}

/// How a phone gets the bytes of a payload image.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ImageDelivery<'a> {
    /// The image is one file, read while it arrives.
    Streamed,
    /// The image is built from its files once all of them are stored.
    Built(&'a BuiltImage),
    /// The image is one file of stock firmware, read once it is stored whole.
    Waited,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "tsify", derive(tsify::Tsify))]
#[serde(deny_unknown_fields)]
pub struct BuiltImage {
    pub size: u64,
    pub sha256: Sha256Digest,
    pub free_bytes: WrittenImage,
    pub unfree_files: BTreeMap<ImagePath, Content>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "tsify", derive(tsify::Tsify))]
#[serde(deny_unknown_fields)]
pub struct WrittenImage {
    pub sha256: Sha256Digest,
    pub size: u64,
}

impl BuiltImage {
    /// The files from which the image of `partition` is built: its free bytes, then each fetched
    /// file and delta file of its unfree files. A file used by several of them comes once for each.
    pub fn fetched_files<'a>(
        &'a self,
        partition: &'a PartitionName,
    ) -> impl Iterator<Item = FetchedFile<'a>> {
        [self.free_bytes_file(partition)]
            .into_iter()
            .chain(self.unfree_files.values().flat_map(Content::fetched_files))
    }

    fn free_bytes_file<'a>(&self, partition: &'a PartitionName) -> FetchedFile<'a> {
        FetchedFile {
            origin: Origin::FreeBytes { partition },
            sha256: self.free_bytes.sha256,
            size: self.free_bytes.size,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "tsify", derive(tsify::Tsify))]
#[serde(tag = "step", rename_all = "snake_case", deny_unknown_fields)]
pub enum Step {
    Flash {
        partition: PartitionName,
        logical: bool,
        /// The slot of `partition` written by the step.
        #[serde(default, skip_serializing_if = "FlashSlot::is_current")]
        slot: FlashSlot,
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

/// The slot of an A/B partition written by a flash step.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "tsify", derive(tsify::Tsify))]
#[serde(rename_all = "snake_case")]
pub enum FlashSlot {
    /// The slot from which the phone boots.
    #[default]
    Current,
    /// The slot from which the phone does not boot.
    Other,
}

impl FlashSlot {
    fn is_current(&self) -> bool {
        *self == Self::Current
    }
}

#[cfg(feature = "tsify")]
#[wasm_bindgen::prelude::wasm_bindgen(typescript_custom_section)]
const STEP_KIND_DECLARATION: &str = r#"export type StepKind = Step["step"];"#;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Release(ReleaseParts);

impl Release {
    /// The release built from `parts`, after checks that its images, install steps and sources fit
    /// together.
    ///
    /// # Errors
    ///
    /// Fails at the first of these faults:
    ///
    /// * an image, or a file of a built image, refers to a source that the release does not list,
    ///   or to a source of another kind than the one it needs;
    /// * the delta of a file of a built image does not fit the file it changes, or the signature
    ///   cut of an APK starts outside its edited blob or outside its stock file after the edit and
    ///   fixups of that file, or the signature of an app import starts outside the installed file;
    /// * the change of a stock file with fixups does not list the size of the file that they make,
    ///   or the change of a stock file without fixups lists one;
    /// * an install step flashes a partition that does not have an image, flashes a partition as
    ///   logical when it is not in the super partition or the other way round, flashes the other
    ///   slot of a logical partition or of a partition not written by the payload of the package,
    ///   or updates the super partition of a package that does not have one;
    /// * a payload partition does not have an image;
    /// * a requirement is limited to one product, or names the variant, a slot or the type of a
    ///   partition, in a format before 4;
    /// * the release lists a source that none of its images uses, or an image archive without
    ///   parts;
    /// * the package lists an uncompressed payload in a format before 4, does not list one in
    ///   format 4 or later, or lists one whose sizes do not add up to its metadata, the bytes of
    ///   its images and its signatures;
    /// * a stock file lists its span in a format before 3;
    /// * the total length of the release does not fit a `u64`.
    pub fn new(parts: ReleaseParts) -> Result<Self, ReleaseError> {
        for (partition, image) in &parts.images {
            match image {
                Image::Built(built) => check_built_image(&parts, partition, built)?,
                Image::Fetched { .. } | Image::Stock { .. } => {
                    for (source, used) in image.source_uses() {
                        parts.check_source(source, used).map_err(|fault| {
                            ReleaseError::ImageSource {
                                partition: partition.clone(),
                                fault,
                            }
                        })?;
                    }
                }
                Image::Shipped { .. } => {}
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
        check_sources(&parts)?;
        check_requirements(&parts)?;
        check_uncompressed_payload(&parts)?;
        if total_length(&parts).is_none() {
            return Err(ReleaseError::TooLarge);
        }
        Ok(Self(parts))
    }

    /// The release that `text` describes, in any format that this version reads.
    ///
    /// # Errors
    ///
    /// Fails when `text` is not a release in a format that this version reads, or when its parts
    /// fail the checks of `Release::new`.
    pub fn from_json(text: &str) -> Result<Self, ReleaseError> {
        Self::new(read_release_parts(text)?)
    }

    /// The release as indented JSON.
    ///
    /// # Errors
    ///
    /// Returns the error of `serde_json` when it cannot write the release.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(&self.0)
    }

    #[must_use]
    pub fn parts(&self) -> &ReleaseParts {
        &self.0
    }

    /// Every file from which the payload is made: the metadata file of the uncompressed payload
    /// when the release lists one, then the files of each payload image. A file used by several
    /// images comes once for each.
    pub fn payload_pieces(&self) -> impl Iterator<Item = FetchedFile<'_>> {
        let parts = &self.0;
        let metadata = parts
            .package
            .uncompressed_payload
            .iter()
            .map(|payload| FetchedFile {
                origin: Origin::PayloadMetadata,
                sha256: payload.metadata_file.sha256,
                size: payload.metadata_file.size,
            });
        let images = payload_images(&parts.images, &parts.package.partitions)
            .flat_map(|(partition, image)| image.pieces(partition));
        metadata.chain(images)
    }

    /// The source at `index`, which a file of this release refers to.
    ///
    /// # Panics
    ///
    /// Panics when `index` lies past the last source of the release. `Release::new` checks that each
    /// file of the release refers to one of its sources, so the index of a file never causes this
    /// panic.
    #[must_use]
    pub fn source(&self, index: SourceIndex) -> &Source {
        &self.0.sources[index.0]
    }

    /// The git repository at `index`, which a git blob of this release refers to.
    ///
    /// # Panics
    ///
    /// Panics when `index` lies past the last source of the release, or points to a source that is
    /// not a git repository. `Release::new` checks that each git blob of the release refers to a git
    /// repository among its sources, so the index of a git blob never causes either panic.
    #[must_use]
    pub fn git_repository(&self, index: SourceIndex) -> &GitRepository {
        self.source(index)
            .git()
            .expect("Release::new accepts only git repositories as the sources of git blobs")
    }
}

/// Why a file of the release cannot be fetched from the source that it names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceFault {
    Missing {
        index: SourceIndex,
        sources: usize,
    },
    WrongKind {
        index: SourceIndex,
        needed: SourceUse,
    },
}

impl ReleaseParts {
    fn check_source(&self, index: SourceIndex, needed: SourceUse) -> Result<(), SourceFault> {
        match self.sources.get(index.0) {
            None => Err(SourceFault::Missing {
                index,
                sources: self.sources.len(),
            }),
            Some(source) if !needed.is_met_by(source) => {
                Err(SourceFault::WrongKind { index, needed })
            }
            Some(_) => Ok(()),
        }
    }
}

fn check_sources(parts: &ReleaseParts) -> Result<(), ReleaseError> {
    let used: BTreeSet<SourceIndex> = parts
        .images
        .values()
        .flat_map(Image::source_uses)
        .map(|(source, _)| source)
        .collect();
    for (index, source) in parts.sources.iter().enumerate() {
        let index = SourceIndex(index);
        if !used.contains(&index) {
            return Err(ReleaseError::SourceUnused { index });
        }
        if let Source::ImageArchive { parts } = source
            && parts.is_empty()
        {
            return Err(ReleaseError::ImageArchiveWithoutParts { index });
        }
    }
    Ok(())
}

fn check_requirements(parts: &ReleaseParts) -> Result<(), ReleaseError> {
    match parts
        .requirements
        .iter()
        .find(|requirement| requirement.is_limited())
    {
        Some(requirement) if !parts.format.lists_limited_requirements() => Err(
            ReleaseError::RequirementInOlderFormat(RequirementInOlderFormat {
                format: parts.format,
                requirement: requirement.clone(),
            }),
        ),
        Some(_) | None => Ok(()),
    }
}

fn check_uncompressed_payload(parts: &ReleaseParts) -> Result<(), ReleaseError> {
    let format = parts.format;
    match (
        &parts.package.uncompressed_payload,
        format.lists_uncompressed_payload(),
    ) {
        (None, true) => Err(ReleaseError::UncompressedPayloadMissing { format }),
        (Some(_), false) => Err(ReleaseError::UncompressedPayloadInOlderFormat { format }),
        (Some(payload), true) => check_payload_layout(parts, payload),
        (None, false) => Ok(()),
    }
}

/// The metadata signature and the payload signature have the same length, and every operation
/// of the payload carries the bytes of its image, so the sizes of the payload add up exactly.
fn check_payload_layout(
    parts: &ReleaseParts,
    payload: &UncompressedPayload,
) -> Result<(), ReleaseError> {
    let signatures_len = to_len(payload.signatures.as_bytes().len());
    let images_size = payload_images(&parts.images, &parts.package.partitions)
        .map(|(_, image)| image.size())
        .try_fold(0u64, u64::checked_add);
    let metadata_file_fits =
        payload.metadata_size.checked_add(signatures_len) == Some(payload.metadata_file.size);
    let payload_fits = images_size
        .and_then(|size| size.checked_add(payload.metadata_file.size))
        .and_then(|size| size.checked_add(signatures_len))
        == Some(payload.size);
    if metadata_file_fits && payload_fits {
        return Ok(());
    }
    Err(ReleaseError::UncompressedPayloadLayout {
        metadata_size: payload.metadata_size,
        metadata_file_size: payload.metadata_file.size,
        signatures_len,
        images_size,
        size: payload.size,
    })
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
        .chain(
            parts
                .package
                .uncompressed_payload
                .iter()
                .map(|payload| payload.metadata_file.size),
        )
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
    match &change.kind {
        ChangeKind::SignatureCut { signature, .. } => signature.written_len(),
        ChangeKind::DexImport {} | ChangeKind::AppImport { .. } => change.size,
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
        Step::Flash {
            partition,
            logical,
            slot: FlashSlot::Other,
        } if *logical || !parts.is_slotted(partition) => {
            Err(ReleaseError::OtherSlotUnwritable(OtherSlotUnwritable {
                partition: partition.clone(),
                logical: *logical,
            }))
        }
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
    Source(SourceFault),
    SignatureOutsideBlob { offset: u64, file_size: u64 },
    SignatureOutsideStockFile { offset: u64, file_size: u64 },
    AppImportOutsideInstalledFile { offset: u64, file_size: u64 },
    FixedSizeMissing { fixups: usize },
    FixedSizeWithoutFixups { fixed_size: u64 },
    Delta(DeltaFault),
    /// The stock file lists its span in a format that does not list spans.
    StockSpanInOlderFormat { format: FormatVersion },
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
    let (source, used) = content.source_use();
    parts
        .check_source(source, used)
        .map_err(ContentFault::Source)?;
    check_app_import(content)?;
    if let Content::Stock {
        stock_span: Some(_),
        ..
    } = content
        && !parts.format.lists_stock_spans()
    {
        return Err(ContentFault::StockSpanInOlderFormat {
            format: parts.format,
        });
    }
    let edited_size = content
        .edit()
        .map_or(content.fetched_file().size, |edit| edit.size);
    match content {
        Content::Changed {
            change:
                SourceChange {
                    kind: ChangeKind::SignatureCut { offset, .. },
                    ..
                },
            ..
        } if lies_outside_file(*offset, edited_size) => Err(ContentFault::SignatureOutsideBlob {
            offset: *offset,
            file_size: edited_size,
        }),
        Content::Stock {
            fixups,
            change: Some(change),
            ..
        } => {
            let file_size = changed_stock_file_size(fixups, change, edited_size)?;
            match change.kind {
                ChangeKind::SignatureCut { offset, .. } if lies_outside_file(offset, file_size) => {
                    Err(ContentFault::SignatureOutsideStockFile { offset, file_size })
                }
                ChangeKind::SignatureCut { .. }
                | ChangeKind::DexImport {}
                | ChangeKind::AppImport { .. } => Ok(()),
            }
        }
        Content::Fetched { .. } | Content::Changed { .. } | Content::Stock { .. } => Ok(()),
    }
}

fn changed_stock_file_size(
    fixups: &[Fixup],
    change: &StockChange,
    edited_size: u64,
) -> Result<u64, ContentFault> {
    match (fixups.len(), change.fixed_size) {
        (0, None) => Ok(edited_size),
        (0, Some(fixed_size)) => Err(ContentFault::FixedSizeWithoutFixups { fixed_size }),
        (fixups, None) => Err(ContentFault::FixedSizeMissing { fixups }),
        (_, Some(fixed_size)) => Ok(fixed_size),
    }
}

fn check_app_import(content: &Content) -> Result<(), ContentFault> {
    match content.change_kind() {
        Some(ChangeKind::AppImport { offset, .. })
            if lies_outside_file(*offset, content.size()) =>
        {
            Err(ContentFault::AppImportOutsideInstalledFile {
                offset: *offset,
                file_size: content.size(),
            })
        }
        Some(
            ChangeKind::SignatureCut { .. }
            | ChangeKind::DexImport {}
            | ChangeKind::AppImport { .. },
        )
        | None => Ok(()),
    }
}

fn lies_outside_file(offset: u64, file_size: u64) -> bool {
    offset == 0 || offset > file_size
}

#[cfg(test)]
mod tests;
