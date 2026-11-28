// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use zip::result::ZipError;

/// Why a file is not a signed APK.
#[derive(Debug)]
pub enum NotSigned {
    /// The file is not a zip archive that the zip crate reads.
    NotAZip(ZipError),
    /// The archive has neither a signature file nor an APK signing block.
    NoSignature,
}

impl Display for NotSigned {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAZip(source) => write!(f, "the file is not a readable zip archive: {source}"),
            Self::NoSignature => write!(
                f,
                "the zip archive has neither a signature file nor an APK signing block"
            ),
        }
    }
}

impl Error for NotSigned {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::NotAZip(source) => Some(source),
            Self::NoSignature => None,
        }
    }
}

/// Why the bytes written by the signer cannot be split off from a signed APK.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// Two entries of the archive have the same name.
    DuplicateNames,
    /// An entry other than a signature file starts at or after the first signature file.
    RecordAfterSignature {
        /// The name of the entry.
        name: String,
    },
    /// The first signature file starts past the end of the APK.
    OffsetPastEnd {
        /// Where the first signature file starts, in bytes.
        offset: u64,
        /// The length of the APK in bytes.
        len: usize,
    },
}

impl Display for Refusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateNames => write!(f, "two entries of the zip archive have the same name"),
            Self::RecordAfterSignature { name } => write!(
                f,
                "{name} starts at or after the first signature file and is not a signature file"
            ),
            Self::OffsetPastEnd { offset, len } => write!(
                f,
                "the first signature file starts at byte {offset}, past the end of the file at byte {len}"
            ),
        }
    }
}

impl Error for Refusal {}

/// Why [`split_signature`](crate::split_signature) fails.
#[derive(Debug)]
pub enum SplitError {
    /// The file is not a signed APK.
    NotSigned(NotSigned),
    /// The APK is signed, but the bytes written by the signer cannot be split off.
    Refused(Refusal),
}

impl From<NotSigned> for SplitError {
    fn from(cause: NotSigned) -> Self {
        Self::NotSigned(cause)
    }
}

impl From<Refusal> for SplitError {
    fn from(cause: Refusal) -> Self {
        Self::Refused(cause)
    }
}

impl Display for SplitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotSigned(cause) => write!(f, "{cause}"),
            Self::Refused(cause) => write!(f, "{cause}"),
        }
    }
}

impl Error for SplitError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::NotSigned(cause) => Some(cause),
            Self::Refused(cause) => Some(cause),
        }
    }
}
