// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;

use crate::{END_RECORD, ONLY_DISK_NUMBER, ZIP64_MARK};

/// The end record of a central directory, or none when a value needs ZIP64 records.
#[must_use]
pub fn end_record(
    entry_count: usize,
    directory_len: usize,
    directory_start: u64,
    comment: &[u8],
) -> Option<Vec<u8>> {
    let count = u16::try_from(entry_count)
        .ok()
        .filter(|&count| count != u16::MAX)?;
    let directory_len = fit_u32(directory_len as u64)?;
    let directory_start = fit_u32(directory_start)?;
    let comment_len = u16::try_from(comment.len()).ok()?;
    Some(
        [
            &END_RECORD.to_le_bytes()[..],
            &ONLY_DISK_NUMBER.to_le_bytes(),
            &ONLY_DISK_NUMBER.to_le_bytes(),
            &count.to_le_bytes(),
            &count.to_le_bytes(),
            &directory_len.to_le_bytes(),
            &directory_start.to_le_bytes(),
            &comment_len.to_le_bytes(),
            comment,
        ]
        .concat(),
    )
}

fn fit_u32(value: u64) -> Option<u32> {
    u32::try_from(value)
        .ok()
        .filter(|&value| value != ZIP64_MARK)
}
