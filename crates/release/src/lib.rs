// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

#![forbid(unsafe_code)]

mod content;
mod delta;
mod error;
mod format_version;
mod layout;
mod lfs;
mod package;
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
pub use error::{OtherSlotUnwritable, ReleaseError, RequirementInOlderFormat};
pub use format_version::FormatVersion;
pub use git_commit::GitCommit;
pub use layout::ReleaseFile;
pub use lfs::{LFS_POINTER_START, lfs_pointer};
pub use package::{
    BuildFacts, BuildTime, BuildTimeError, ChunkOperation, ChunkOperationKind, Package,
    PackageFacts, PackageSignatures, PartitionBuild, Postinstall, SuperGroup, SuperPartition,
    UncompressedPayload,
};
pub use release::{
    BuiltImage, ContentFault, FlashSlot, Image, Release, ReleaseParts, SourceFault, Step,
    WrittenImage, payload_images,
};
pub use requirement::{InvalidVariable, PhoneFact, RequiredValue, RequiredVariable, Requirement};
pub use source::{GitRepository, Source, SourceUse};
pub use stock::StockPackage;
pub use stock_span::{SpanEndsBeforeStart, StockSpan};
pub use store::{BuiltImageFiles, BuiltImageStores, FileStore, StoredFile};
pub use text::{
    ImagePath, InvalidText, OtaCertificate, PartitionName, PhonePartitionName, ProductName,
    PropertyValue, ReleaseName, RepositoryName, RepositoryPath, StockPackageAddress,
    StockPackageName, SuperGroupName, TextKind,
};
