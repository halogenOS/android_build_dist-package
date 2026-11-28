use std::error::Error;
use std::fmt;
use std::str::Utf8Error;

use crate::{Capability, Xattr};

/// Why the metadata of a file cannot be read or written.
#[derive(Debug)]
pub enum MetadataError {
    /// Permission bits set a bit above `0o7777`.
    ModeOutOfRange {
        /// The bits.
        bits: u16,
    },
    /// A mode in text that does not have four octal digits.
    ModeSpelling(String),
    /// An `SELinux` label is not UTF-8.
    SelinuxLabelNotUtf8(Utf8Error),
    /// An `SELinux` label is empty.
    SelinuxLabelEmpty,
    /// An `SELinux` label contains a NUL character.
    SelinuxLabelHasNul,
    /// A capability name that matches no Linux capability.
    UnknownCapability(String),
    /// A list of capabilities has this capability twice.
    DuplicateCapability(Capability),
    /// A capability mask sets a bit that does not belong to a Linux capability.
    UnknownCapabilityBits {
        /// The mask.
        bits: u64,
    },
    /// A `security.capability` value does not have the 20 bytes of revision 2.
    CapabilityValueSize {
        /// The number of bytes of the value.
        len: usize,
    },
    /// A `security.capability` value is not of revision 2.
    CapabilityRevision {
        /// The first word of the value, which contains its revision and flags.
        magic_etc: u32,
    },
    /// A `security.capability` value has flags other than effective.
    CapabilityFlags {
        /// The first word of the value, which contains its revision and flags.
        magic_etc: u32,
    },
    /// A `security.capability` value has inheritable capabilities.
    CapabilityInheritable {
        /// The mask of the inheritable capabilities.
        inheritable: u64,
    },
    /// A `security.capability` value does not grant a capability.
    CapabilityEmpty,
    /// A file has the same extended attribute twice.
    DuplicateXattr {
        /// The attribute.
        xattr: Xattr,
    },
}

impl fmt::Display for MetadataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ModeOutOfRange { bits } => {
                write!(
                    f,
                    "mode {bits:#o} has bits above the permission bits 0o7777"
                )
            }
            Self::ModeSpelling(text) => {
                write!(f, "mode {text:?} is not four octal digits such as 0755")
            }
            Self::SelinuxLabelNotUtf8(inner) => write!(f, "SELinux label is not UTF-8: {inner}"),
            Self::SelinuxLabelEmpty => f.write_str("SELinux label is empty"),
            Self::SelinuxLabelHasNul => f.write_str("SELinux label contains a NUL"),
            Self::UnknownCapability(name) => write!(f, "unknown Linux capability {name:?}"),
            Self::DuplicateCapability(capability) => write!(
                f,
                "Linux capability {} appears twice in the list",
                capability.name()
            ),
            Self::UnknownCapabilityBits { bits } => {
                write!(
                    f,
                    "capability mask {bits:#x} has bits no Linux capability uses"
                )
            }
            Self::CapabilityValueSize { len } => write!(
                f,
                "security.capability value has {len} bytes, but revision 2 has 20"
            ),
            Self::CapabilityRevision { magic_etc } => write!(
                f,
                "security.capability value is not revision 2 (magic_etc {magic_etc:#010x})"
            ),
            Self::CapabilityFlags { magic_etc } => write!(
                f,
                "security.capability value has flags other than effective (magic_etc {magic_etc:#010x})"
            ),
            Self::CapabilityInheritable { inheritable } => write!(
                f,
                "security.capability value has an inheritable set ({inheritable:#x})"
            ),
            Self::CapabilityEmpty => {
                f.write_str("security.capability value has an empty set of capabilities")
            }
            Self::DuplicateXattr { xattr } => write!(f, "attribute {xattr} appears twice"),
        }
    }
}

impl Error for MetadataError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SelinuxLabelNotUtf8(inner) => Some(inner),
            Self::ModeOutOfRange { .. }
            | Self::ModeSpelling(_)
            | Self::SelinuxLabelEmpty
            | Self::SelinuxLabelHasNul
            | Self::UnknownCapability(_)
            | Self::DuplicateCapability(_)
            | Self::UnknownCapabilityBits { .. }
            | Self::CapabilityValueSize { .. }
            | Self::CapabilityRevision { .. }
            | Self::CapabilityFlags { .. }
            | Self::CapabilityInheritable { .. }
            | Self::CapabilityEmpty
            | Self::DuplicateXattr { .. } => None,
        }
    }
}
