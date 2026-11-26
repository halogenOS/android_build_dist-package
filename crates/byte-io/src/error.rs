// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::io;
use std::ops::Range;

use crate::Digest;

#[derive(Debug)]
pub enum SourceError {
    Io(io::Error),
    Store(io::Error),
    PastEnd {
        offset: u64,
        len: u64,
        size: u64,
    },
    BodyEndedEarly {
        declared: u64,
        delivered: u64,
    },
    BodyExceedsLength {
        declared: u64,
    },
    Integrity {
        range: Range<u64>,
        expected: Digest,
        found: Digest,
    },
    Decode {
        range: Range<u64>,
        source: io::Error,
    },
    Structure {
        source: io::Error,
    },
    Unsupported {
        format: String,
        source: io::Error,
    },
    BodyChanged,
    Host {
        name: String,
        message: String,
    },
    Transfer {
        fault: TransferFault,
        source: io::Error,
    },
    Absent,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferFault {
    Unavailable,
    Changed,
}

impl SourceError {
    #[must_use]
    pub fn structure(invalid: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self::Structure {
            source: io::Error::new(io::ErrorKind::InvalidData, invalid),
        }
    }

    #[must_use]
    pub fn unsupported(format: &str, layout: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self::Unsupported {
            format: format.to_owned(),
            source: io::Error::new(io::ErrorKind::Unsupported, layout),
        }
    }
}

impl Display for SourceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(source) => write!(f, "read failed: {source}"),
            Self::Store(source) => {
                write!(
                    f,
                    "the store of the copy failed to deliver the bytes: {source}"
                )
            }
            Self::PastEnd { offset, len, size } => write!(
                f,
                "read of {len} bytes at offset {offset} reaches past the end of a source of {size} bytes"
            ),
            Self::BodyEndedEarly {
                declared,
                delivered,
            } => write!(
                f,
                "body ended after {delivered} bytes but declared {declared} bytes"
            ),
            Self::BodyExceedsLength { declared } => {
                write!(
                    f,
                    "body delivered more than the {declared} bytes it declared"
                )
            }
            Self::Integrity {
                range,
                expected,
                found,
            } => write!(
                f,
                "the bytes {}..{} do not match their checksum: expected {expected}, found {found}",
                range.start, range.end
            ),
            Self::Decode { range, source } => write!(
                f,
                "the bytes {}..{} could not be decoded: {source}",
                range.start, range.end
            ),
            Self::Structure { source } => {
                write!(f, "the structure around the bytes is invalid: {source}")
            }
            Self::Unsupported { format, source } => write!(
                f,
                "the {format} structure around the bytes has a layout that is not supported: {source}"
            ),
            Self::BodyChanged => f.write_str("body delivered other bytes than at an earlier read"),
            Self::Host { name, message } => {
                write!(f, "the host failed the read: {name}: {message}")
            }
            Self::Transfer { source, .. } => write!(f, "the transfer failed: {source}"),
            Self::Absent => f.write_str("the bytes are not in the source yet"),
        }
    }
}

impl Error for SourceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(source)
            | Self::Store(source)
            | Self::Decode { source, .. }
            | Self::Structure { source }
            | Self::Unsupported { source, .. }
            | Self::Transfer { source, .. } => Some(source),
            Self::PastEnd { .. }
            | Self::BodyEndedEarly { .. }
            | Self::BodyExceedsLength { .. }
            | Self::Integrity { .. }
            | Self::BodyChanged
            | Self::Host { .. }
            | Self::Absent => None,
        }
    }
}

impl From<io::Error> for SourceError {
    fn from(source: io::Error) -> Self {
        Self::Io(source)
    }
}

impl From<SourceError> for io::Error {
    fn from(error: SourceError) -> Self {
        match error {
            SourceError::Io(source) => source,
            other => Self::other(other),
        }
    }
}

#[derive(Debug)]
pub enum CopyError {
    Source(SourceError),
    Sink(io::Error),
}

impl Display for CopyError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Source(source) => write!(f, "could not read the body: {source}"),
            Self::Sink(source) => write!(f, "could not write the body: {source}"),
        }
    }
}

impl Error for CopyError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Source(source) => Some(source),
            Self::Sink(source) => Some(source),
        }
    }
}

impl From<SourceError> for CopyError {
    fn from(source: SourceError) -> Self {
        Self::Source(source)
    }
}
