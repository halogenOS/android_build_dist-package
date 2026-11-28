// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::fmt;
use zip_records::{EntryContentsError, ZipReadError};

#[derive(Debug)]
pub enum AppImportError {
    Read(ZipReadError),
    Contents {
        name: String,
        source: EntryContentsError,
    },
    Zip64 {
        name: String,
    },
}

impl fmt::Display for AppImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(source) => write!(f, "the APK cannot be read: {source}"),
            Self::Contents { name, source } => write!(f, "{name} cannot be read: {source}"),
            Self::Zip64 { name } => write!(f, "{name} needs ZIP64 records once deflated again"),
        }
    }
}

impl Error for AppImportError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Read(source) => Some(source),
            Self::Contents { source, .. } => Some(source),
            Self::Zip64 { .. } => None,
        }
    }
}
