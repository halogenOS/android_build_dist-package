//! The metadata of a file in a partition image: its mode, user, group, `SELinux` label and
//! capabilities, and their extended attributes.

#![forbid(unsafe_code)]

mod capability;
mod error;
mod mode;
mod selinux;
/// Metadata of files for tests.
#[cfg(feature = "testing")]
pub mod testing;
mod xattr;

pub use capability::{Capability, CapabilitySet};
pub use error::MetadataError;
pub use mode::Mode;
pub use selinux::{NulPolicy, SelinuxLabel};
pub use xattr::{XATTR_INDEX_SECURITY, Xattr};

/// The metadata of a file stored in a partition image.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Metadata {
    /// The permission bits.
    pub mode: Mode,
    /// The id of the owning user.
    pub uid: u32,
    /// The id of the owning group.
    pub gid: u32,
    /// The `SELinux` label, none when the file does not have one.
    pub selinux: Option<SelinuxLabel>,
    /// The capabilities granted by the file, empty when it does not grant any.
    pub capabilities: CapabilitySet,
}

impl Metadata {
    /// The metadata of a file from the mode, the user, the group and the extended attributes of its
    /// inode.
    ///
    /// # Errors
    ///
    /// Fails when the `SELinux` label or the capabilities in `xattrs` cannot be read, or when
    /// `xattrs` has one of them twice.
    pub fn from_inode<'a>(
        inode_mode: u16,
        uid: u32,
        gid: u32,
        xattrs: impl IntoIterator<Item = (Xattr, &'a [u8])>,
    ) -> Result<Self, MetadataError> {
        let mut selinux = None;
        let mut capabilities = None;
        for (xattr, value) in xattrs {
            let repeated = match xattr {
                Xattr::Selinux => selinux
                    .replace(SelinuxLabel::from_xattr_value(value)?)
                    .is_some(),
                Xattr::Capability => capabilities
                    .replace(CapabilitySet::from_xattr_value(value)?)
                    .is_some(),
            };
            if repeated {
                return Err(MetadataError::DuplicateXattr { xattr });
            }
        }
        Ok(Self {
            mode: Mode::from_inode_mode(inode_mode),
            uid,
            gid,
            selinux,
            capabilities: capabilities.unwrap_or_default(),
        })
    }

    /// The extended attributes that store the label and the capabilities of the file, with the
    /// label ending in a NUL or not as set by `nul`. Only a label or a set of capabilities present
    /// on the file gets an attribute.
    pub fn xattrs(&self, nul: NulPolicy) -> impl Iterator<Item = (Xattr, Vec<u8>)> {
        let selinux = self
            .selinux
            .as_ref()
            .map(|label| (Xattr::Selinux, label.to_xattr_value(nul)));
        let capabilities = (!self.capabilities.is_empty()).then(|| {
            let value = self.capabilities.to_xattr_value();
            (Xattr::Capability, value.to_vec())
        });
        selinux.into_iter().chain(capabilities)
    }
}
