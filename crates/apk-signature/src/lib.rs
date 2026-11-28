// SPDX-License-Identifier: GPL-3.0-only

//! Finds the bytes written by the signer of an APK: from the first signature file, or from the
//! APK signing block where the APK does not have a signature file, to the end of the APK.

#![forbid(unsafe_code)]

mod error;
mod signer_files;
#[cfg(feature = "testing")]
pub mod testing;

use std::io::Cursor;

use zip::ZipArchive;
use zip::result::ZipError;

pub use crate::error::{NotSigned, Refusal, SplitError};
use crate::signer_files::is_written_by_signer;

/// The bytes written by the signer into an APK.
#[derive(Debug, Eq, PartialEq)]
pub struct SignaturePart<'a> {
    /// Where the signer's bytes start in the APK, in bytes.
    pub offset: u64,
    /// The bytes from the offset to the end of the APK.
    pub bytes: &'a [u8],
}

const SIGNING_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";

const DESCRIPTOR_SIGNATURE: [u8; 4] = *b"PK\x07\x08";

const DESCRIPTOR_FIELDS_LEN: u64 = 12;
const DESCRIPTOR_FIELDS_LEN_ZIP64: u64 = 20;

const ZIP64_SIZE: u64 = 0xffff_ffff;

struct ZipEntryStart {
    name: String,
    start: u64,
}

/// Splits `signed` at the first byte that the signer wrote into the APK, and returns that offset
/// with the bytes from it to the end.
///
/// # Errors
///
/// Fails when `signed` is not a zip archive or does not have a signature, when two entries have the
/// same name, when a record follows the signature files, or when the signature starts past the end
/// of `signed`.
pub fn split_signature(signed: &[u8]) -> Result<SignaturePart<'_>, SplitError> {
    let mut archive = ZipArchive::new(Cursor::new(signed)).map_err(NotSigned::NotAZip)?;
    if archive.has_duplicate_names() {
        return Err(Refusal::DuplicateNames.into());
    }
    let entries = (0..archive.len())
        .map(|index| {
            let entry = archive.by_index_data(index)?;
            Ok(ZipEntryStart {
                name: entry.name()?.into_owned(),
                start: entry.header_start(),
            })
        })
        .collect::<Result<Vec<_>, ZipError>>()
        .map_err(NotSigned::NotAZip)?;
    let first_signature_file = entries
        .iter()
        .filter(|entry| is_written_by_signer(&entry.name))
        .map(|entry| entry.start)
        .min();
    let offset = match first_signature_file {
        Some(offset) => {
            if let Some(entry) = entries
                .iter()
                .find(|entry| entry.start >= offset && !is_written_by_signer(&entry.name))
            {
                return Err(Refusal::RecordAfterSignature {
                    name: entry.name.clone(),
                }
                .into());
            }
            offset
        }
        None if has_signing_block(signed, archive.central_directory_start()) => {
            end_of_records(&mut archive, signed).map_err(NotSigned::NotAZip)?
        }
        None => return Err(NotSigned::NoSignature.into()),
    };
    let bytes = usize::try_from(offset)
        .ok()
        .and_then(|at| signed.get(at..))
        .ok_or(Refusal::OffsetPastEnd {
            offset,
            len: signed.len(),
        })?;
    Ok(SignaturePart { offset, bytes })
}

fn has_signing_block(signed: &[u8], directory_start: u64) -> bool {
    usize::try_from(directory_start)
        .ok()
        .and_then(|end| signed.get(..end)?.last_chunk::<16>())
        == Some(SIGNING_BLOCK_MAGIC)
}

fn end_of_records(archive: &mut ZipArchive<Cursor<&[u8]>>, signed: &[u8]) -> Result<u64, ZipError> {
    let mut end = 0;
    for index in 0..archive.len() {
        let entry = archive.by_index_raw(index)?;
        let data_end = entry
            .data_start()
            .and_then(|start| start.checked_add(entry.compressed_size()))
            .ok_or(ZipError::InvalidArchive(
                "an entry ends past 2^64 bytes".into(),
            ))?;
        let record_end = if entry.flags().is_using_data_descriptor() {
            let signature = usize::try_from(data_end)
                .ok()
                .and_then(|at| signed.get(at..)?.first_chunk::<4>());
            let signature_len = if signature == Some(&DESCRIPTOR_SIGNATURE) {
                4
            } else {
                0
            };
            let fields_len = if entry.compressed_size() >= ZIP64_SIZE || entry.size() >= ZIP64_SIZE
            {
                DESCRIPTOR_FIELDS_LEN_ZIP64
            } else {
                DESCRIPTOR_FIELDS_LEN
            };
            data_end + signature_len + fields_len
        } else {
            data_end
        };
        end = end.max(record_end);
    }
    Ok(end)
}
