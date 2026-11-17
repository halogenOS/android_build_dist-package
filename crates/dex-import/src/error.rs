// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-or-later

use std::error::Error;
use std::fmt;

use zip_records::ZipReadError;

#[derive(Debug, Eq, PartialEq)]
pub enum DexImportError {
    Read(ZipReadError),
    Zip64,
    DuplicateName { name: String },
    CompressedDex { name: String },
    ExtraTooLong { name: String },
}

impl fmt::Display for DexImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(source) => write!(f, "the jar cannot be read: {source}"),
            Self::Zip64 => f.write_str("the installed jar needs ZIP64 records"),
            Self::DuplicateName { name } => write!(f, "the jar has two entries named {name}"),
            Self::CompressedDex { name } => write!(
                f,
                "{name} is compressed in the jar, and storing it uncompressed is not repeated"
            ),
            Self::ExtraTooLong { name } => {
                write!(f, "the extra field of {name} is too long for its padding")
            }
        }
    }
}

impl Error for DexImportError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Read(source) => Some(source),
            Self::Zip64
            | Self::DuplicateName { .. }
            | Self::CompressedDex { .. }
            | Self::ExtraTooLong { .. } => None,
        }
    }
}
