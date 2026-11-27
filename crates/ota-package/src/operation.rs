// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::io::Write;

use bzip2::Compression;
use bzip2::write::BzEncoder;
use lzma_sdk_xz::CompressError;
use release::ChunkOperationKind;

/// The data of a chunk operation of `kind` for the image bytes `chunk`.
///
/// # Errors
///
/// Fails for `ChunkOperationKind::ReplaceXz` when `chunk` has `u32::MAX` bytes or more. The xz
/// compressor compresses fewer bytes at once.
pub fn operation_data(kind: ChunkOperationKind, chunk: Vec<u8>) -> Result<Vec<u8>, CompressError> {
    match kind {
        ChunkOperationKind::Replace => Ok(chunk),
        ChunkOperationKind::ReplaceBz => Ok(bzip2_level_9(&chunk)),
        ChunkOperationKind::ReplaceXz => lzma_sdk_xz::compress(&chunk),
    }
}

fn bzip2_level_9(chunk: &[u8]) -> Vec<u8> {
    let mut encoder = BzEncoder::new(Vec::new(), Compression::best());
    encoder
        .write_all(chunk)
        .and_then(|()| encoder.finish())
        .expect("bzip2 writes into memory")
}
