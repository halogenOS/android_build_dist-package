use std::fmt;

pub const XATTR_INDEX_SECURITY: u8 = 6;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Xattr {
    Selinux,
    Capability,
}

impl Xattr {
    pub const ALL: [Self; 2] = [Self::Selinux, Self::Capability];

    #[must_use]
    pub const fn security_suffix(self) -> &'static str {
        match self {
            Self::Selinux => "selinux",
            Self::Capability => "capability",
        }
    }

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
