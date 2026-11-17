// SPDX-License-Identifier: GPL-3.0-or-later

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use zip::result::ZipError;

#[derive(Debug)]
pub enum NotSigned {
    NotAZip(ZipError),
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

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Refusal {
    DuplicateNames,
    RecordAfterSignature { name: String },
    OffsetPastEnd { offset: u64, len: usize },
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

#[derive(Debug)]
pub enum SplitError {
    NotSigned(NotSigned),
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
