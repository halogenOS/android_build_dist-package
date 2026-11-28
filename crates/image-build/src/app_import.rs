// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::fmt;
use std::rc::Rc;

use app_import::{AppImportError, signed_apk_entries};
use byte_io::{Body, SourceError, VecBody, read_all, to_len};
use release::ApkSignature;

use crate::signed::{SignatureError, signed_apk_tail};

/// Why the signed APK of an app import cannot be made.
#[derive(Debug)]
pub enum AppImportApkError {
    /// The APK of the source cannot be read.
    Read(SourceError),
    /// The entries written by signapk for the APK cannot be made.
    Copy(AppImportError),
    /// The signature cannot be added to the APK.
    Signature(SignatureError),
}

impl fmt::Display for AppImportApkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(source) => write!(f, "the APK of the source cannot be read: {source}"),
            Self::Copy(source) => write!(f, "the APK of the source cannot be signed: {source}"),
            Self::Signature(source) => {
                write!(f, "the signature cannot be added to the APK: {source}")
            }
        }
    }
}

impl Error for AppImportApkError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Read(source) => Some(source),
            Self::Copy(source) => Some(source),
            Self::Signature(source) => Some(source),
        }
    }
}

pub(crate) fn installed_apk(
    apk: &dyn Body,
    signature: &ApkSignature,
) -> Result<Rc<dyn Body>, AppImportApkError> {
    let bytes = read_all(apk).map_err(AppImportApkError::Read)?;
    let entries = signed_apk_entries(&bytes).map_err(AppImportApkError::Copy)?;
    let tail = signed_apk_tail(
        to_len(entries.records.len()),
        &entries.directory,
        signature,
        &[],
    )
    .map_err(AppImportApkError::Signature)?;
    Ok(Rc::new(VecBody::new([entries.records, tail].concat())))
}
