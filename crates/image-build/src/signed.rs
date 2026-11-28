// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::fmt;
use std::rc::Rc;

use byte_io::{Body, BodyPass, BodyReader, READ_PIECE_LEN, Scratch, SourceError, to_len};
use release::ApkSignature;
use zip_records::{ZipReadError, end_record, read_central_directory, read_directory_entries};

/// Why the signature cannot be added to an APK.
#[derive(Debug)]
pub enum SignatureError {
    /// The entries of the central directory of the signed APK cannot be read.
    DirectoryEntries(ZipReadError),
    /// The signed APK needs ZIP64 records.
    Zip64,
}

impl fmt::Display for SignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DirectoryEntries(source) => write!(
                f,
                "the entries of the central directory of the signed APK cannot be read: {source}"
            ),
            Self::Zip64 => f.write_str("the signed APK needs ZIP64 records"),
        }
    }
}

impl Error for SignatureError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::DirectoryEntries(source) => Some(source),
            Self::Zip64 => None,
        }
    }
}

/// Why the signature of an APK cannot be added again.
#[derive(Debug)]
pub enum SignatureCutError {
    /// The APK of the source cannot be read.
    Read(SourceError),
    /// The central directory of the APK of the source cannot be read.
    StockDirectory(ZipReadError),
    /// The signature cannot be added to the APK.
    Signature(SignatureError),
}

impl fmt::Display for SignatureCutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(source) => write!(f, "the APK of the source cannot be read: {source}"),
            Self::StockDirectory(source) => write!(
                f,
                "the central directory of the APK of the source cannot be read: {source}"
            ),
            Self::Signature(source) => {
                write!(f, "the APK of the source cannot be signed: {source}")
            }
        }
    }
}

impl Error for SignatureCutError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Read(source) => Some(source),
            Self::StockDirectory(source) => Some(source),
            Self::Signature(source) => Some(source),
        }
    }
}

/// The APK that the signing made from the records of `apk` before `offset`, followed by the
/// entries of the central directory of `apk` for those records.
pub(crate) fn signed_apk(
    apk: Rc<dyn Body>,
    offset: u64,
    signature: &ApkSignature,
) -> Result<Rc<dyn Body>, SignatureCutError> {
    let apk_tail = read_from(&*apk, offset).map_err(SignatureCutError::Read)?;
    let directory =
        read_central_directory(&apk_tail, offset).map_err(SignatureCutError::StockDirectory)?;
    let start_directory: Vec<u8> = directory
        .entries
        .iter()
        .filter(|entry| u64::from(entry.local_offset) < offset)
        .flat_map(|entry| entry.bytes)
        .copied()
        .collect();
    let tail = signed_apk_tail(offset, &start_directory, signature, directory.comment)
        .map_err(SignatureCutError::Signature)?;
    Ok(Rc::new(SignedBody {
        blob: apk,
        offset,
        tail,
    }))
}

/// The bytes of a signed APK after its first `start_len` bytes, which are the records that
/// `start_directory` describes.
pub(crate) fn signed_apk_tail(
    start_len: u64,
    start_directory: &[u8],
    signature: &ApkSignature,
    comment: &[u8],
) -> Result<Vec<u8>, SignatureError> {
    let records_and_block = signature.records_and_block.as_bytes();
    let directory = [
        start_directory,
        signature.signer_directory_entries.as_bytes(),
    ]
    .concat();
    let entry_count = read_directory_entries(&directory)
        .map_err(SignatureError::DirectoryEntries)?
        .len();
    let directory_start = start_len + to_len(records_and_block.len());
    let end = end_record(entry_count, directory.len(), directory_start, comment)
        .ok_or(SignatureError::Zip64)?;
    Ok([records_and_block, &directory, &end].concat())
}

fn read_from(body: &dyn Body, offset: u64) -> Result<Vec<u8>, SourceError> {
    let mut scratch = Scratch::new(READ_PIECE_LEN);
    let mut pass = BodyPass::open(body)?;
    let _skipped = pass.visit_next(offset, &mut scratch, |_| Ok::<_, SourceError>(()))?;
    let mut tail = Vec::new();
    let _read = pass.visit_next(u64::MAX, &mut scratch, |piece| {
        tail.extend_from_slice(piece);
        Ok::<_, SourceError>(())
    })?;
    Ok(tail)
}

struct SignedBody {
    blob: Rc<dyn Body>,
    offset: u64,
    tail: Vec<u8>,
}

impl Body for SignedBody {
    fn len(&self) -> u64 {
        self.offset + to_len(self.tail.len())
    }

    fn open(&self) -> Result<Box<dyn BodyReader + '_>, SourceError> {
        Ok(Box::new(SignedReader {
            blob: self.blob.open()?,
            offset: self.offset,
            delivered: 0,
            tail: &self.tail,
        }))
    }
}

struct SignedReader<'a> {
    blob: Box<dyn BodyReader + 'a>,
    offset: u64,
    delivered: u64,
    tail: &'a [u8],
}

impl BodyReader for SignedReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, SourceError> {
        let remaining = self.offset - self.delivered;
        if remaining == 0 {
            return BodyReader::read(&mut self.tail, buf);
        }
        let window = buf
            .len()
            .min(usize::try_from(remaining).unwrap_or(usize::MAX));
        let read = self.blob.read(&mut buf[..window])?;
        if read == 0 && window > 0 {
            return Err(SourceError::BodyEndedEarly {
                declared: self.offset,
                delivered: self.delivered,
            });
        }
        self.delivered += to_len(read);
        Ok(read)
    }
}
