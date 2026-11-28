// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::fmt;

use zip_records::ZipReadError;

/// Why the installed jar cannot be made from a jar.
#[derive(Debug, Eq, PartialEq)]
pub enum DexImportError {
    /// The central directory of the jar cannot be read.
    Read(ZipReadError),
    /// The installed jar needs ZIP64 records.
    Zip64,
    /// Two entries of the jar have the same name.
    DuplicateName {
        /// The name.
        name: String,
    },
    /// A dex file is compressed in the jar, which the build does not store uncompressed again.
    CompressedDex {
        /// The name of the entry.
        name: String,
    },
    /// The extra field of an entry gets too long for the padding that aligns its data.
    ExtraTooLong {
        /// The name of the entry.
        name: String,
    },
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
