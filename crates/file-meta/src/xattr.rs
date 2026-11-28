use std::fmt;

/// The index of the name prefix `security.` of an extended attribute in EROFS.
pub const XATTR_INDEX_SECURITY: u8 = 6;

/// An extended attribute of a file, read and written by this crate, in the `security.` namespace.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Xattr {
    /// `security.selinux`, the `SELinux` label.
    Selinux,
    /// `security.capability`, the capabilities granted by the file.
    Capability,
}

impl Xattr {
    /// Both attributes.
    pub const ALL: [Self; 2] = [Self::Selinux, Self::Capability];

    /// The name of the attribute after `security.`.
    #[must_use]
    pub const fn security_suffix(self) -> &'static str {
        match self {
            Self::Selinux => "selinux",
            Self::Capability => "capability",
        }
    }

    /// The attribute whose name after `security.` is `suffix`, none for another attribute.
    #[must_use]
    pub fn from_security_suffix(suffix: &[u8]) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|xattr| xattr.security_suffix().as_bytes() == suffix)
    }
}

impl fmt::Display for Xattr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "security.{}", self.security_suffix())
    }
}
