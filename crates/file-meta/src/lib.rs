#![forbid(unsafe_code)]

mod capability;
mod error;
mod mode;
mod selinux;
#[cfg(feature = "testing")]
pub mod testing;
mod xattr;

pub use capability::{Capability, CapabilitySet};
pub use error::MetadataError;
pub use mode::Mode;
pub use selinux::{NulPolicy, SelinuxLabel};
pub use xattr::{XATTR_INDEX_SECURITY, Xattr};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Metadata {
    pub mode: Mode,
    pub uid: u32,
    pub gid: u32,
    pub selinux: Option<SelinuxLabel>,
    pub capabilities: CapabilitySet,
}

impl Metadata {
    /// The metadata of a file from the mode, the owner and the extended attributes of its inode.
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
