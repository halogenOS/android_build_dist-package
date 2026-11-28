use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::MetadataError;

/// The permission bits of a file, at most `0o7777`, written as four octal digits such as `0755`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct Mode(u16);

impl Mode {
    const PERMISSION_MASK: u16 = 0o7777;

    /// The permission bits `bits`.
    ///
    /// # Errors
    ///
    /// Fails when `bits` sets a bit outside `0o7777`.
    pub const fn new(bits: u16) -> Result<Self, MetadataError> {
        if bits & !Self::PERMISSION_MASK == 0 {
            Ok(Self(bits))
        } else {
            Err(MetadataError::ModeOutOfRange { bits })
        }
    }

    /// The permission bits of `inode_mode`, without its file type.
    #[must_use]
    pub const fn from_inode_mode(inode_mode: u16) -> Self {
        Self(inode_mode & Self::PERMISSION_MASK)
    }

    /// The permission bits as a number.
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04o}", self.0)
    }
}

impl FromStr for Mode {
    type Err = MetadataError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let spelling_error = || MetadataError::ModeSpelling(text.to_owned());
        if text.len() != 4 || !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(spelling_error());
        }
        let bits = u16::from_str_radix(text, 8).map_err(|_| spelling_error())?;
        Self::new(bits)
    }
}

impl TryFrom<String> for Mode {
    type Error = MetadataError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<Mode> for String {
    fn from(mode: Mode) -> Self {
        mode.to_string()
    }
}
