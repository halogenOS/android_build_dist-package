// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-or-later

use std::error::Error;
use std::fmt;
use std::io;

use zip_records::ZipReadError;

#[derive(Debug)]
pub enum AppImportError {
    Read(ZipReadError),
    Method { name: String, method: u16 },
    Inflate { name: String, source: io::Error },
    Zip64 { name: String },
}

impl fmt::Display for AppImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(source) => write!(f, "the APK cannot be read: {source}"),
            Self::Method { name, method } => {
                write!(
                    f,
                    "{name} is compressed with method {method}, which is not deflate"
                )
            }
            Self::Inflate { name, source } => write!(f, "{name} cannot be inflated: {source}"),
            Self::Zip64 { name } => write!(f, "{name} needs ZIP64 records once deflated again"),
        }
    }
}

impl Error for AppImportError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Read(source) => Some(source),
            Self::Inflate { source, .. } => Some(source),
            Self::Method { .. } | Self::Zip64 { .. } => None,
        }
    }
}
