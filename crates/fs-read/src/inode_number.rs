// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

/// The number of an inode in a partition image: the ext4 inode number or the EROFS node id.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct InodeNumber(u64);

impl InodeNumber {
    /// The inode with the number `number`.
    #[must_use]
    pub const fn new(number: u64) -> Self {
        Self(number)
    }

    /// The number as the image stores it.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}
