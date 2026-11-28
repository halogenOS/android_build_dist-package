// SPDX-License-Identifier: GPL-3.0-only

use std::fmt::{self, Display, Formatter};

/// The bytes of a checksum, written as lowercase hexadecimal digits.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Digest(Vec<u8>);

impl Digest {
    /// The checksum of `bytes`.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl Display for Digest {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}
