// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-or-later

use sha256::Sha256Digest;

pub const LFS_POINTER_START: &str = "version https://git-lfs.github.com/spec/v1\n";

#[must_use]
pub fn lfs_pointer(sha256: Sha256Digest, size: u64) -> String {
    format!("{LFS_POINTER_START}oid sha256:{sha256}\nsize {size}\n")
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
