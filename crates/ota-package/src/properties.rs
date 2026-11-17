// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-or-later

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sha256::Sha256Digest;

use crate::metadata::key_value_line;

pub(crate) struct PayloadProperties {
    pub payload_len: u64,
    pub metadata_digest: Sha256Digest,
    pub metadata_len: u64,
}

impl PayloadProperties {
    pub(crate) fn text(&self, payload_digest: &Sha256Digest) -> Vec<u8> {
        [
            key_value_line("FILE_HASH", &STANDARD.encode(payload_digest.as_bytes())),
            key_value_line("FILE_SIZE", &self.payload_len.to_string()),
            key_value_line(
                "METADATA_HASH",
                &STANDARD.encode(self.metadata_digest.as_bytes()),
            ),
            key_value_line("METADATA_SIZE", &self.metadata_len.to_string()),
        ]
        .concat()
        .into_bytes()
    }

    pub(crate) fn len(&self) -> u64 {
        self.text(&Sha256Digest::of(&[])).len() as u64
    }
}
