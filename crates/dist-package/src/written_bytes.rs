// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::fmt;

use byte_io::to_len;
use ota_package::PackageError;
use sha256::{RunningDigest, Sha256Digest};

use crate::partition_check::PartitionsDifference;

pub(crate) struct WrittenBytes {
    label: &'static str,
    signed_sha256: Sha256Digest,
    signed_size: u64,
    digest: RunningDigest,
    size: u64,
    shown_percent: Option<u64>,
}

impl WrittenBytes {
    pub(crate) fn new(label: &'static str, signed_sha256: Sha256Digest, signed_size: u64) -> Self {
        Self {
            label,
            signed_sha256,
            signed_size,
            digest: RunningDigest::default(),
            size: 0,
            shown_percent: None,
        }
    }

    pub(crate) fn take(&mut self, bytes: &[u8]) {
        self.digest.update(bytes);
        self.size += to_len(bytes.len());
        let percent = self.size * 100 / self.signed_size.max(1);
        if self.shown_percent == Some(percent) {
            return;
        }
        self.shown_percent = Some(percent);
        eprint!("\rWriting {}: {percent}%", self.label);
    }

    pub(crate) fn finish(self) -> Result<(), WrittenBytesDifference> {
        eprintln!();
        let written_sha256 = self.digest.finish();
        if (written_sha256, self.size) == (self.signed_sha256, self.signed_size) {
            return Ok(());
        }
        Err(WrittenBytesDifference {
            label: self.label,
            written_sha256,
            written_size: self.size,
            signed_sha256: self.signed_sha256,
            signed_size: self.signed_size,
        })
    }
}

#[derive(Debug)]
pub(crate) struct WrittenBytesDifference {
    label: &'static str,
    written_sha256: Sha256Digest,
    written_size: u64,
    signed_sha256: Sha256Digest,
    signed_size: u64,
}

impl fmt::Display for WrittenBytesDifference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            label,
            written_sha256,
            written_size,
            signed_sha256,
            signed_size,
        } = self;
        write!(
            f,
            "this tool writes {label} of {written_size} bytes with the SHA-256 {written_sha256} \
             from the release images, and the signed one has {signed_size} bytes with the SHA-256 \
             {signed_sha256}"
        )
    }
}

/// A failure to write a signed file again from the release images with the same bytes.
#[derive(Debug)]
pub(crate) enum RewriteFailure {
    Partitions(PartitionsDifference),
    Write {
        label: &'static str,
        source: PackageError,
    },
    Bytes(WrittenBytesDifference),
}

impl fmt::Display for RewriteFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Partitions(difference) => {
                write!(f, "{difference}, so the signatures do not apply")
            }
            Self::Write { label, source } => write!(
                f,
                "this tool cannot write {label} from the release images: {source}"
            ),
            Self::Bytes(difference) => write!(f, "{difference}, so the signatures do not apply"),
        }
    }
}

impl Error for RewriteFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Write { source, .. } => Some(source),
            Self::Partitions(_) | Self::Bytes(_) => None,
        }
    }
}
