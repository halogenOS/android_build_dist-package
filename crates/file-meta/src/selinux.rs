use std::fmt;

use serde::{Deserialize, Serialize};

use crate::MetadataError;

/// Whether a `security.selinux` value ends in a NUL character.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum NulPolicy {
    /// The value ends in a NUL character.
    Terminated,
    /// The value is the label alone.
    Unterminated,
}

/// An `SELinux` label, such as `u:object_r:vendor_file:s0`: not empty and without a NUL character.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct SelinuxLabel(String);

impl SelinuxLabel {
    /// The `SELinux` label `label`.
    ///
    /// # Errors
    ///
    /// Fails when `label` is empty or contains a NUL character.
    pub fn new(label: String) -> Result<Self, MetadataError> {
        if label.is_empty() {
            return Err(MetadataError::SelinuxLabelEmpty);
        }
        if label.contains('\0') {
            return Err(MetadataError::SelinuxLabelHasNul);
        }
        Ok(Self(label))
    }

    /// Reads the label in a `security.selinux` value, with or without its ending NUL.
    ///
    /// # Errors
    ///
    /// Fails when the value is not UTF-8, or when the label is empty or contains a NUL character.
    pub fn from_xattr_value(value: &[u8]) -> Result<Self, MetadataError> {
        let text = value.strip_suffix(&[0]).unwrap_or(value);
        let text = std::str::from_utf8(text).map_err(MetadataError::SelinuxLabelNotUtf8)?;
        Self::new(text.to_owned())
    }

    /// The label as a `security.selinux` value, ending in a NUL as set by `nul`.
    #[must_use]
    pub fn to_xattr_value(&self, nul: NulPolicy) -> Vec<u8> {
        let mut value = Vec::with_capacity(self.0.len() + 1);
        value.extend_from_slice(self.0.as_bytes());
        if nul == NulPolicy::Terminated {
            value.push(0);
        }
        value
    }

    /// The text of the label.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SelinuxLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for SelinuxLabel {
    type Error = MetadataError;

    fn try_from(label: String) -> Result<Self, Self::Error> {
        Self::new(label)
    }
}

impl From<SelinuxLabel> for String {
    fn from(label: SelinuxLabel) -> Self {
        label.0
    }
}
