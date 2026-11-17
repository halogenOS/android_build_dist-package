// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-or-later

use std::error::Error;
use std::fmt;
use std::rc::Rc;

use app_import::{AppImportError, signed_apk_entries};
use byte_io::{Body, SourceError, VecBody, read_all};
use release::Signature;

use crate::signed::SignedBody;

#[derive(Debug)]
pub enum AppImportApkError {
    Read(SourceError),
    Copy(AppImportError),
}

impl fmt::Display for AppImportApkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(source) => write!(f, "the APK of the source cannot be read: {source}"),
            Self::Copy(source) => write!(f, "the APK of the source cannot be signed: {source}"),
        }
    }
}

impl Error for AppImportApkError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Read(source) => Some(source),
            Self::Copy(source) => Some(source),
        }
    }
}

pub(crate) fn installed_apk(
    apk: &dyn Body,
    signature: &Signature,
) -> Result<Rc<dyn Body>, AppImportApkError> {
    let bytes = read_all(apk).map_err(AppImportApkError::Read)?;
    let entries = signed_apk_entries(&bytes).map_err(AppImportApkError::Copy)?;
    Ok(Rc::new(SignedBody {
        offset: entries.len() as u64,
        blob: Rc::new(VecBody::new(entries)),
        signature: signature.as_bytes().to_vec(),
    }))
}
