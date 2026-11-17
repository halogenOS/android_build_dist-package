// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-or-later

use std::collections::BTreeSet;

use zip_records::{CentralEntry, ZIP64_EXTRA};

use crate::STORED;
use crate::error::DexImportError;

const EXTENDED_TIMESTAMP_TAG: u16 = 0x5455;
const DEX_PREFIX: &[u8] = b"classes";
const DEX_SUFFIX: &[u8] = b".dex";

pub(crate) struct CopiedEntry<'a> {
    pub entry: CentralEntry<'a>,
    pub extra: Vec<u8>,
}

impl CopiedEntry<'_> {
    pub(crate) fn extra_len(&self, extra: &[u8]) -> Result<u16, DexImportError> {
        u16::try_from(extra.len()).map_err(|_| DexImportError::ExtraTooLong {
            name: self.entry.display_name(),
        })
    }
}

pub(crate) fn copy_entries(
    entries: Vec<CentralEntry<'_>>,
) -> Result<Vec<CopiedEntry<'_>>, DexImportError> {
    let mut names = BTreeSet::new();
    entries
        .into_iter()
        .map(|entry| {
            if !names.insert(entry.name) {
                return Err(DexImportError::DuplicateName {
                    name: entry.display_name(),
                });
            }
            if entry.method != STORED && is_dex(entry.name) {
                return Err(DexImportError::CompressedDex {
                    name: entry.display_name(),
                });
            }
            let extra = without_dropped_extras(entry.extra);
            Ok(CopiedEntry { entry, extra })
        })
        .collect()
}

fn is_dex(name: &[u8]) -> bool {
    name.starts_with(DEX_PREFIX)
        && name.ends_with(DEX_SUFFIX)
        && name.len() >= DEX_PREFIX.len() + DEX_SUFFIX.len()
        && !name.contains(&b'/')
}

fn without_dropped_extras(mut extra: &[u8]) -> Vec<u8> {
    let mut kept = Vec::new();
    while let [tag_low, tag_high, len_low, len_high, rest @ ..] = extra {
        let tag = u16::from_le_bytes([*tag_low, *tag_high]);
        let len = usize::from(u16::from_le_bytes([*len_low, *len_high]));
        if len > rest.len() {
            break;
        }
        let (field, after) = extra.split_at(4 + len);
        if tag != ZIP64_EXTRA && tag != EXTENDED_TIMESTAMP_TAG {
            kept.extend_from_slice(field);
        }
        extra = after;
    }
    kept.extend_from_slice(extra);
    kept
}
