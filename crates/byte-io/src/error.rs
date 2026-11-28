// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::io;
use std::ops::Range;

use crate::Digest;

/// Why bytes cannot be read from a source or a body.
#[derive(Debug)]
pub enum SourceError {
    /// The read failed in the operating system.
    Io(io::Error),
    /// The store that has a copy of the bytes failed to deliver them.
    Store(io::Error),
    /// The read goes past the end of the source.
    PastEnd {
        /// The offset of the first byte of the read.
        offset: u64,
        /// The number of bytes of the read.
        len: u64,
        /// The number of bytes of the source.
        size: u64,
    },
    /// The body ended before its declared length.
    BodyEndedEarly {
        /// The number of bytes that the body declared.
        declared: u64,
        /// The number of bytes that the body delivered.
        delivered: u64,
    },
    /// The body delivered more bytes than its declared length.
    BodyExceedsLength {
        /// The number of bytes that the body declared.
        declared: u64,
    },
    /// The bytes do not match their required checksum.
    Integrity {
        /// The range of the source whose bytes were checked.
        range: Range<u64>,
        /// The checksum required for the bytes.
        expected: Digest,
        /// The checksum of the bytes that were read.
        found: Digest,
    },
    /// Compressed bytes cannot be decoded.
    Decode {
        /// The range of the source whose bytes were decoded.
        range: Range<u64>,
        /// The error of the decoder.
        source: io::Error,
    },
    /// The format around the bytes, such as a file system or an archive, is invalid.
    Structure {
        /// What is invalid.
        source: io::Error,
    },
    /// The format around the bytes has a layout unsupported by this reader.
    Unsupported {
        /// The name of the format.
        format: String,
        /// The unsupported layout.
        source: io::Error,
    },
    /// The host of a web page failed the read, with the name and message of its error.
    Host {
        /// The name of the host error.
        name: String,
        /// The message of the host error.
        message: String,
    },
    /// The download of the bytes failed.
    Transfer {
        /// What went wrong with the download.
        fault: TransferFault,
        /// The error of the download.
        source: io::Error,
    },
    /// The bytes of `range` are not in the source yet, and a fetch of them makes them readable.
    Absent {
        /// The offsets needed by the read and missing from the source.
        range: Range<u64>,
    },
}

/// What went wrong with a download.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferFault {
    /// The host cannot deliver the file.
    Unavailable,
    /// The file on the host changed while it was downloaded.
    Changed,
}

impl SourceError {
    /// An error for a format around the bytes that `invalid` describes as invalid.
    #[must_use]
    pub fn structure(invalid: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self::Structure {
            source: io::Error::new(io::ErrorKind::InvalidData, invalid),
        }
    }

    /// An error for the layout of `format` described by `layout`, unsupported by this reader.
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
                "read of {len} bytes at offset {offset} goes past the end of a source of {size} bytes"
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
            Self::Host { name, message } => {
                write!(f, "the host failed the read: {name}: {message}")
            }
            Self::Transfer { source, .. } => write!(f, "the transfer failed: {source}"),
            Self::Absent { range } => write!(
                f,
                "the bytes {}..{} are not in the source yet",
                range.start, range.end
            ),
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
            | Self::Host { .. }
            | Self::Absent { .. } => None,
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

/// Why a body cannot be copied into a writer.
#[derive(Debug)]
pub enum CopyError {
    /// The body cannot be read.
    Source(SourceError),
    /// The writer failed.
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
