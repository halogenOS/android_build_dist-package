// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::fmt;
use std::io::{self, Write};

use byte_io::{ByteSource, SourceError, clamp_len, to_len};

#[derive(Debug)]
pub(crate) enum BuildMismatch {
    Differs { offset: u64 },
    ReadBuild(SourceError),
}

impl fmt::Display for BuildMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Differs { offset } => write!(
                f,
                "the image differs from the image made by the build at byte {offset}"
            ),
            Self::ReadBuild(source) => {
                write!(f, "the image made by the build cannot be read: {source}")
            }
        }
    }
}

impl Error for BuildMismatch {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Differs { .. } => None,
            Self::ReadBuild(source) => Some(source),
        }
    }
}

pub(crate) struct BuildComparison<'a> {
    build: &'a dyn ByteSource,
    compared: u64,
    expected: Vec<u8>,
}

impl<'a> BuildComparison<'a> {
    pub(crate) fn new(build: &'a dyn ByteSource) -> Self {
        Self {
            build,
            compared: 0,
            expected: Vec::new(),
        }
    }

    pub(crate) fn check_complete(&self) -> Result<(), BuildMismatch> {
        if self.compared < self.build.len() {
            return Err(BuildMismatch::Differs {
                offset: self.compared,
            });
        }
        Ok(())
    }

    fn compare(&mut self, bytes: &[u8]) -> Result<(), BuildMismatch> {
        let comparable = clamp_len(self.build.len().saturating_sub(self.compared), bytes.len());
        self.expected.resize(comparable, 0);
        self.build
            .read_at(self.compared, &mut self.expected)
            .map_err(BuildMismatch::ReadBuild)?;
        let differing = bytes
            .iter()
            .zip(&self.expected)
            .position(|(written, expected)| written != expected)
            .or((comparable < bytes.len()).then_some(comparable));
        if let Some(at) = differing {
            return Err(BuildMismatch::Differs {
                offset: self.compared + to_len(at),
            });
        }
        self.compared += to_len(bytes.len());
        Ok(())
    }
}

impl Write for BuildComparison<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.compare(bytes).map_err(io::Error::other)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use byte_io::MemorySource;

    use super::*;

    fn mismatch_at(build: &[u8], pieces: &[&[u8]]) -> Option<u64> {
        let build = MemorySource::new(build.to_vec());
        let mut comparison = BuildComparison::new(&build);
        let written = pieces
            .iter()
            .try_for_each(|piece| comparison.compare(piece))
            .and_then(|()| comparison.check_complete());
        match written {
            Ok(()) => None,
            Err(BuildMismatch::Differs { offset }) => Some(offset),
            Err(BuildMismatch::ReadBuild(source)) => panic!("{source}"),
        }
    }

    #[test]
    fn the_bytes_of_the_image_match() {
        assert_eq!(mismatch_at(b"abcdef", &[b"abc", b"def"]), None);
    }

    #[test]
    fn a_differing_byte_is_the_mismatch() {
        assert_eq!(mismatch_at(b"abcdef", &[b"abc", b"dxf"]), Some(4));
    }

    #[test]
    fn a_byte_past_the_end_of_the_image_is_the_mismatch() {
        assert_eq!(mismatch_at(b"abc", &[b"ab", b"cd"]), Some(3));
    }

    #[test]
    fn the_end_of_fewer_bytes_than_the_image_is_the_mismatch() {
        assert_eq!(mismatch_at(b"abcdef", &[b"abcd"]), Some(4));
    }
}
