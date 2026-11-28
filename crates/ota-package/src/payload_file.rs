// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::BTreeMap;

use release::{ChunkOperation, PackageFacts, PartitionName, Signature};

use crate::PackageError;
use crate::package::write_framed_on_threads;
use crate::payload::{Payload, PayloadFraming, PayloadImageSource};

/// Writes the payload of an OTA package to `out` in order, and returns the bytes around its
/// operation data. Worker threads build the operation data from `images`.
///
/// # Errors
///
/// Fails as `write_on_threads` does, and when a signature has another length than the payload
/// signature.
pub fn write_payload_on_threads(
    facts: &PackageFacts,
    partitions: &BTreeMap<PartitionName, Vec<ChunkOperation>>,
    metadata_signature: &Signature,
    payload_signature: &Signature,
    images: Vec<PayloadImageSource>,
    mut out: impl FnMut(&[u8]),
) -> Result<PayloadFraming, PackageError> {
    let framing = write_framed_on_threads(
        partitions,
        images,
        |operations| {
            Payload::framing_for(
                facts,
                operations,
                metadata_signature.as_bytes(),
                payload_signature.as_bytes(),
            )
        },
        PayloadFraming::head,
        |_, _| {},
        &mut out,
    )?;
    out(&framing.tail);
    Ok(framing)
}
