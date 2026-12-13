// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

//! Writes the OTA package of a release from its payload images, with the signatures listed by
//! the release, and reads the signatures and operations of a signed OTA package.

#![forbid(unsafe_code)]

mod error;
mod layout;
mod metadata;
mod names;
mod operation;
mod package;
mod payload;
mod payload_file;
mod properties;
mod signed;
mod worker_pool;
mod zip;

pub use error::{OperationDataDifference, PackageError};
pub use metadata::{PartitionStateError, read_partition_builds};
pub use names::{
    APEX_INFO_ENTRY, AVB_PUBLIC_KEY_ENTRY, CARE_MAP_ENTRY, CERTIFICATE_ENTRY, METADATA_PROTO_ENTRY,
    PAYLOAD_ENTRY,
};
pub use operation::operation_data;
pub use package::{OtaPackage, package_entries, write_on_threads};
pub use payload::{
    ListedChunk, PartitionOperations, PayloadChunk, PayloadFraming, PayloadImage,
    PayloadImageSource, PayloadOperations,
};
pub use payload_file::write_payload_on_threads;
pub use signed::{
    SignedPayload, SignedReadError, chunk_operations, comment_signature, snapshot_compression,
};
