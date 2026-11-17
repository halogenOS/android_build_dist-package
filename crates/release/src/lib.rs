// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-or-later

#![forbid(unsafe_code)]

mod content;
mod delta;
mod error;
mod format_version;
mod layout;
mod lfs;
mod package;
mod release;
mod stock;
mod store;
mod text;

pub use byte_delta::{Base64Bytes, Base64BytesError, DeltaFault, DeltaPiece, DeltaPieces};
pub use content::{
    ApkSignature, Content, EmptySignature, FetchedFile, Origin, Signature, SourceBlob,
    SourceChange, SourceIndex,
};
pub use delta::{Delta, Edit};
pub use error::ReleaseError;
pub use format_version::FormatVersion;
pub use layout::ReleaseFile;
pub use lfs::{LFS_POINTER_START, lfs_pointer};
pub use package::{
    BuildFacts, BuildTime, BuildTimeError, ChunkOperation, ChunkOperationKind, Package,
    PackageFacts, PackageSignatures, PartitionBuild, Postinstall, SuperGroup, SuperPartition,
};
pub use release::{
    BuiltImage, ContentFault, Image, Release, ReleaseParts, RequiredVariable, Requirement, Source,
    Step, UnknownVariable, WrittenImage, payload_images,
};
pub use stock::{StockFirmware, StockFixup, StockPackage};
pub use store::{BuiltImageFiles, BuiltImageStores, FileStore, StoredFile};
pub use text::{
    GitCommit, ImagePath, InvalidText, LibraryName, OtaCertificate, PartitionName, PropertyValue,
    ReleaseName, RepositoryName, RepositoryPath, StockPackageAddress, StockPackageName,
    SuperGroupName, TextKind,
};
