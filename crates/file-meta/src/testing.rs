// SPDX-License-Identifier: GPL-3.0-only

use crate::{CapabilitySet, Metadata, Mode, SelinuxLabel};

/// The `SELinux` label of a file of the vendor partition.
pub const VENDOR_FILE_LABEL: &str = "u:object_r:vendor_file:s0";

/// The metadata of a file with these fields.
///
/// # Panics
///
/// Panics when `label` is not a valid `SelinuxLabel`.
#[must_use]
pub fn metadata(
    mode: u16,
    (uid, gid): (u32, u32),
    label: Option<&str>,
    capabilities: CapabilitySet,
) -> Metadata {
    Metadata {
        mode: Mode::from_inode_mode(mode),
        uid,
        gid,
        selinux: label.map(|label| {
            SelinuxLabel::new(label.to_owned()).expect("the test label is a valid label")
        }),
        capabilities,
    }
}

/// The metadata of a file of `mode` owned by root, without a label or capabilities.
#[must_use]
pub fn plain(mode: u16) -> Metadata {
    metadata(mode, (0, 0), None, CapabilitySet::default())
}

/// The metadata of a file of `mode` owned by root and the group `shell` (2000), with the label of a
/// vendor file and without capabilities.
#[must_use]
pub fn vendor_file(mode: u16) -> Metadata {
    metadata(
        mode,
        (0, 2000),
        Some(VENDOR_FILE_LABEL),
        CapabilitySet::default(),
    )
}
