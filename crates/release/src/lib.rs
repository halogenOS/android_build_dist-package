// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

//! The manifest of a release: what a phone must report before the release installs on it, the
//! public sources and images from which the release is installed, the install steps and the OTA
//! package, with the checks that these fit together. The build writes it and the updater reads it.

#![forbid(unsafe_code)]

mod content;
mod date;
mod delta;
mod error;
mod format_version;
mod layout;
mod lfs;
mod ota_certificate;
mod package;
mod patch_level;
mod publication;
mod release;
mod requirement;
mod source;
mod stock;
mod stock_span;
mod store;
mod text;
mod v1;

pub use byte_delta::{Base64Bytes, Base64BytesError, DeltaFault, DeltaPiece, DeltaPieces};
pub use content::{
    ApkSignature, ChangeKind, Content, EmptySignature, FetchedFile, Origin, Signature, SourceBlob,
    SourceChange, SourceIndex, StockChange,
};
pub use delta::{Delta, Edit};
pub use error::{
    OtherSlotUnwritable, ReleaseError, RequirementInOlderFormat, SnapshotCompressionFault,
};
pub use format_version::FormatVersion;
pub use git_commit::GitCommit;
pub use layout::ReleaseFile;
pub use lfs::{
    ContinuedTransfer, FileFacts, LFS_POINTER_START, RawFetch, ResumedFetch, lfs_pointer,
};
pub use ota_certificate::OtaCertificate;
pub use package::{
    BuildFacts, BuildTime, BuildTimeError, ChunkOperation, ChunkOperationKind, CowEstimate,
    Package, PackageFacts, PackageSignatures, PartitionBuild, Postinstall, SnapshotCompression,
    SnapshotCompressionFeatures, SuperGroup, SuperPartition, UncompressedPayload,
};
pub use patch_level::PatchLevel;
pub use publication::{BuildKind, ReleaseTag, title_device};
pub use release::{
    BuiltImage, ContentFault, FlashSlot, Image, ImageDelivery, Release, ReleaseParts, SourceFault,
    Step, WrittenImage, payload_images,
};
pub use requirement::{InvalidVariable, PhoneFact, RequiredValue, RequiredVariable, Requirement};
pub use source::{GitRepository, Source, SourceUse};
pub use stock::StockPackage;
pub use stock_span::{SpanEndsBeforeStart, StockSpan};
pub use store::{BuiltImageFiles, BuiltImageStores, FileStore, StoredFile};
pub use text::{
    ImagePath, InvalidText, PartitionName, PhonePartitionName, ProductName, PropertyValue,
    ReleaseName, RepositoryName, RepositoryPath, StockPackageAddress, StockPackageName,
    SuperGroupName, TextKind,
};
