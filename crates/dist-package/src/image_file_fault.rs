// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::fmt;
use std::path::PathBuf;

use byte_io::SourceError;
use release::{DeltaFault, RepositoryPath};
use sha256::Sha256Digest;

use crate::error::ChangeCause;

const WRITE_LIST_AGAIN: &str = "Write unfree-files.json in the signing run that wrote the \
     target-files directory, from the tree that the build used, then run the command again.";

#[derive(Debug)]
pub(crate) enum ImageFileFault {
    Unreadable(SourceError),
    InstalledDiffers {
        listed: Sha256Digest,
        found: Sha256Digest,
    },
    TreeDiffers {
        tree: PathBuf,
        listed: Sha256Digest,
        found: Sha256Digest,
    },
    DeltaFile {
        delta: PathBuf,
        source: serde_json::Error,
    },
    DeltaDoesNotFit {
        delta: PathBuf,
        fault: DeltaFault,
    },
    Changed {
        source_path: RepositoryPath,
        cause: ChangeCause,
    },
    StockChanged {
        tree: PathBuf,
        cause: ChangeCause,
    },
}

impl ImageFileFault {
    pub(crate) fn next_step(&self) -> &'static str {
        match self {
            Self::Unreadable(_) => {
                "Check that the target-files directory is complete and that no build writes to it, \
                 then run the command again."
            }
            Self::InstalledDiffers { .. } => WRITE_LIST_AGAIN,
            Self::TreeDiffers { .. } => {
                "Declare the delta file of our edit and the size of the file of the public source \
                 in its public_source_file module, write the delta file with \
                 fetch-public-sources write-deltas, then build again."
            }
            Self::DeltaFile { .. } | Self::DeltaDoesNotFit { .. } => {
                "Write the delta file again with fetch-public-sources write-deltas, then build \
                 again."
            }
            Self::Changed { .. } => {
                "Install the file of the source unchanged, or as an APK signed again, an \
                 android_app_import APK or a dex_import jar, then build again."
            }
            Self::StockChanged { .. } => {
                "Install our copy of the stock file unchanged, or as an APK signed again, an \
                 android_app_import APK or a dex_import jar, then build again."
            }
        }
    }
}

impl fmt::Display for ImageFileFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable(source) => write!(f, "cannot be read: {source}"),
            Self::InstalledDiffers { listed, found } => write!(
                f,
                "has the SHA-256 {found}, and unfree-files.json lists {listed}"
            ),
            Self::TreeDiffers {
                tree,
                listed,
                found,
            } => write!(
                f,
                "comes from {}, which has the SHA-256 {found}, and its public source declares \
                 {listed} and no delta file",
                tree.display()
            ),
            Self::DeltaFile { delta, source } => {
                write!(
                    f,
                    "has the delta file {}, which is not a delta: {source}",
                    delta.display()
                )
            }
            Self::DeltaDoesNotFit { delta, fault } => {
                write!(f, "has the delta file {}: {fault}", delta.display())
            }
            Self::Changed { source_path, cause } => write!(
                f,
                "cannot be rebuilt from the file {source_path} of its source: {cause}"
            ),
            Self::StockChanged { tree, cause } => write!(
                f,
                "cannot be rebuilt from {}, our copy of the stock file that the page makes: {cause}",
                tree.display()
            ),
        }
    }
}

impl Error for ImageFileFault {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Unreadable(source) => Some(source),
            Self::DeltaFile { source, .. } => Some(source),
            Self::DeltaDoesNotFit { fault, .. } => Some(fault),
            Self::InstalledDiffers { .. }
            | Self::TreeDiffers { .. }
            | Self::Changed { .. }
            | Self::StockChanged { .. } => None,
        }
    }
}
