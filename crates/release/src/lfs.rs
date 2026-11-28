// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use byte_io::to_len;
use sha256::Sha256Digest;

/// The first line of a Git LFS pointer file, as the Git LFS specification v1 writes it.
pub const LFS_POINTER_START: &str = "version https://git-lfs.github.com/spec/v1\n";

/// The Git LFS pointer file of a file of `size` bytes with the SHA-256 `sha256`.
#[must_use]
pub fn lfs_pointer(sha256: Sha256Digest, size: u64) -> String {
    format!("{LFS_POINTER_START}oid sha256:{sha256}\nsize {size}\n")
}

/// The size and SHA-256 of all bytes of a file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileFacts {
    /// The number of bytes of the file.
    pub size: u64,
    /// The SHA-256 of the file.
    pub sha256: Sha256Digest,
}

impl FileFacts {
    /// The facts of the Git LFS pointer stored by a repository in place of a file with these
    /// facts.
    #[must_use]
    pub fn lfs_pointer(self) -> Self {
        let pointer = lfs_pointer(self.sha256, self.size);
        Self {
            size: to_len(pointer.len()),
            sha256: Sha256Digest::of(pointer.as_bytes()),
        }
    }
}

/// What a whole fetch from the raw address of a file in a git repository received.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RawFetch {
    /// The bytes of the listed file.
    ListedFile,
    /// The Git LFS pointer of the listed file, so its bytes are at the LFS address.
    LfsPointer,
    /// Bytes that are neither the file nor its pointer.
    OtherBytes,
}

impl RawFetch {
    /// What a fetch that received bytes of the facts `found` received, for a file listed with the
    /// facts `listed`.
    #[must_use]
    pub fn judge(listed: FileFacts, found: FileFacts) -> Self {
        if found == listed {
            Self::ListedFile
        } else if found == listed.lfs_pointer() {
            Self::LfsPointer
        } else {
            Self::OtherBytes
        }
    }
}

/// How a transfer that continued the stored bytes of a file ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContinuedTransfer {
    /// The stored and the continued bytes together have these facts.
    Received(FileFacts),
    /// The host does not have bytes for the range that continues the stored bytes.
    RangeRefused,
}

/// What a fetch that continued the stored bytes of a file has to do next.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResumedFetch {
    /// The stored and the continued bytes are the listed file.
    Complete,
    /// The host cannot continue the stored bytes, so the fetch starts again from byte 0.
    FetchFromStart,
}

impl ResumedFetch {
    /// What to do after `transfer` continued the stored bytes of a file listed with the facts
    /// `listed`.
    #[must_use]
    pub fn judge(listed: FileFacts, transfer: ContinuedTransfer) -> Self {
        match transfer {
            ContinuedTransfer::Received(found) if found == listed => Self::Complete,
            ContinuedTransfer::Received(_) | ContinuedTransfer::RangeRefused => {
                Self::FetchFromStart
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use super::*;

    const MODEM_POINTER: &str = "version https://git-lfs.github.com/spec/v1\n\
        oid sha256:66851aea58cd4a624cbbcae759cb6df8115f81e10338883dab135f0d11b586ab\n\
        size 180908032\n";

    #[test]
    fn writes_the_pointer_of_a_commit() {
        let sha256 = Sha256Digest::from_str(
            "66851aea58cd4a624cbbcae759cb6df8115f81e10338883dab135f0d11b586ab",
        )
        .expect("the digest is 64 hexadecimal digits");
        assert_eq!(lfs_pointer(sha256, 180_908_032), MODEM_POINTER);
    }
}
