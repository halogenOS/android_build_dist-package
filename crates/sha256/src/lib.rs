// SPDX-License-Identifier: GPL-3.0-only

#![forbid(unsafe_code)]

use std::error::Error;
use std::fmt;
use std::io;
use std::str::FromStr;

use byte_io::{Body, RunningChecksum, Scratch, SourceError, visit_pieces};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const DIGEST_LEN: usize = 32;
const TEXT_LEN: usize = 2 * DIGEST_LEN;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
#[cfg_attr(feature = "tsify", derive(tsify::Tsify), tsify(type = "string"))]
#[serde(try_from = "String", into = "String")]
pub struct Sha256Digest([u8; DIGEST_LEN]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DigestError {
    Length { len: usize },
    NotLowercaseHex,
}

impl Sha256Digest {
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }

    /// The SHA-256 of the bytes of `body`.
    ///
    /// # Errors
    ///
    /// Fails when `body` cannot be read or returns another number of bytes than its length.
    pub fn of_body(body: &dyn Body, scratch: &mut Scratch) -> Result<Self, SourceError> {
        let mut digest = RunningDigest::default();
        let _read: u64 = visit_pieces(body, scratch, |piece| {
            digest.update(piece);
            Ok::<(), SourceError>(())
        })?;
        Ok(digest.finish())
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

#[derive(Clone, Default)]
pub struct RunningDigest(Sha256);

impl RunningDigest {
    pub fn update(&mut self, piece: &[u8]) {
        self.0.update(piece);
    }

    #[must_use]
    pub fn finish(self) -> Sha256Digest {
        Sha256Digest(self.0.finalize().into())
    }
}

impl RunningChecksum for RunningDigest {
    type Value = Sha256Digest;

    fn update(&mut self, piece: &[u8]) {
        Self::update(self, piece);
    }

    fn finish(self) -> Sha256Digest {
        Self::finish(self)
    }
}

impl io::Write for RunningDigest {
    fn write(&mut self, piece: &[u8]) -> io::Result<usize> {
        self.update(piece);
        Ok(piece.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl FromStr for Sha256Digest {
    type Err = DigestError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if !text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(DigestError::NotLowercaseHex);
        }
        if text.len() != TEXT_LEN {
            return Err(DigestError::Length { len: text.len() });
        }
        let mut digest = [0; DIGEST_LEN];
        for (index, byte) in digest.iter_mut().enumerate() {
            let pair = &text[2 * index..2 * index + 2];
            *byte = u8::from_str_radix(pair, 16).map_err(|_| DigestError::NotLowercaseHex)?;
        }
        Ok(Self(digest))
    }
}

impl TryFrom<String> for Sha256Digest {
    type Error = DigestError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<[u8; DIGEST_LEN]> for Sha256Digest {
    fn from(bytes: [u8; DIGEST_LEN]) -> Self {
        Self(bytes)
    }
}

impl From<Sha256Digest> for String {
    fn from(digest: Sha256Digest) -> Self {
        digest.to_string()
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl fmt::Display for DigestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Length { len } => {
                write!(
                    f,
                    "the digest has {len} characters, but it needs {TEXT_LEN}"
                )
            }
            Self::NotLowercaseHex => {
                f.write_str("the digest has a character that is not 0-9 or a-f")
            }
        }
    }
}

impl Error for DigestError {}
