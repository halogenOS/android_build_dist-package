use std::ops::Range;

use byte_io::to_len;
use file_meta::{Capability, CapabilitySet, SelinuxLabel};
use fs_read::{Entry, Walked, WalkedEntry};

pub use fs_read::testing::bytes::{put, put_u16, put_u32, to_u16, to_u32};
pub use fs_read::testing::erofs_image::BLOCK;

pub const ROOT_LABEL: &str = "u:object_r:vendor_file:s0";
pub const CND_LABEL: &str = "u:object_r:vendor_cnd_exec:s0";
pub const CND_UID: u32 = 70_000;
pub const CND_GID: u32 = 1000;
pub const SHELL_GID: u32 = 2000;
pub const XATTR_INDEX_SECURITY: u8 = 6;
pub const XATTR_INDEX_TRUSTED: u8 = 4;
pub const SELINUX_NAME: &str = "selinux";
pub const CAPABILITY_NAME: &str = "capability";

pub fn cnd_capabilities() -> CapabilitySet {
    [
        Capability::NetBindService,
        Capability::NetAdmin,
        Capability::BlockSuspend,
    ]
    .into_iter()
    .collect()
}

pub fn find<'a>(walked: &'a Walked, path: &str) -> &'a WalkedEntry {
    walked
        .entries
        .iter()
        .find(|walked| walked.path == path)
        .unwrap_or_else(|| panic!("{path} is not in the walk"))
}

pub fn root_entry(walked: &Walked) -> WalkedEntry {
    WalkedEntry {
        path: "/".to_owned(),
        entry: Entry::Dir,
        metadata: walked.root.clone(),
    }
}

pub fn sorted_paths(walked: &Walked) -> Vec<&str> {
    let mut paths: Vec<&str> = walked.entries.iter().map(|e| e.path.as_str()).collect();
    paths.sort_unstable();
    paths
}

pub fn source_range(range: &Range<usize>) -> Range<u64> {
    to_len(range.start)..to_len(range.end)
}

pub fn assert_metadata(
    entry: &WalkedEntry,
    (mode, uid, gid): (u16, u32, u32),
    selinux: Option<&str>,
    capabilities: CapabilitySet,
) {
    let metadata = &entry.metadata;
    assert_eq!(metadata.mode.bits(), mode, "mode of {}", entry.path);
    assert_eq!(metadata.uid, uid, "uid of {}", entry.path);
    assert_eq!(metadata.gid, gid, "gid of {}", entry.path);
    assert_eq!(
        metadata.selinux.as_ref().map(SelinuxLabel::as_str),
        selinux,
        "label of {}",
        entry.path
    );
    assert_eq!(
        metadata.capabilities, capabilities,
        "capabilities of {}",
        entry.path
    );
}
