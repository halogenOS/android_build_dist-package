// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::fmt;

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize};

use crate::{GitCommit, RepositoryName, RepositoryPath, StockPackage};

const RAW_CONTENT_PREFIX: &str = "https://raw.githubusercontent.com/";

const LFS_CONTENT_PREFIX: &str = "https://media.githubusercontent.com/media/";

const PATH_NAME: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~')
    .remove(b'!')
    .remove(b'$')
    .remove(b'&')
    .remove(b'\'')
    .remove(b'(')
    .remove(b')')
    .remove(b'*')
    .remove(b'+')
    .remove(b',')
    .remove(b';')
    .remove(b'=')
    .remove(b':')
    .remove(b'@');

/// A public source that files of the release are fetched from, of one of the kinds that a
/// `public_source` of Soong declares.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Source {
    /// A git repository at one commit.
    Git(GitRepository),
    /// A stock OTA package.
    OtaPackage(StockPackage),
    /// A 7z archive of partition images, each named `<partition>.img`, split into parts.
    ImageArchive {
        /// The parts, in the order in which they join into the archive.
        parts: Vec<StockPackage>,
    },
}

impl Source {
    /// The git repository, where the source is one.
    #[must_use]
    pub fn git(&self) -> Option<&GitRepository> {
        match self {
            Self::Git(repository) => Some(repository),
            Self::OtaPackage(_) | Self::ImageArchive { .. } => None,
        }
    }

    /// The files of a stock firmware that the source is downloaded as, none for a git
    /// repository.
    #[must_use]
    pub fn stock_packages(&self) -> &[StockPackage] {
        match self {
            Self::Git(_) => &[],
            Self::OtaPackage(package) => std::slice::from_ref(package),
            Self::ImageArchive { parts } => parts,
        }
    }
}

/// What a file of the release fetches from its source, which only some kinds of source have.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceUse {
    /// A file of a git repository at a commit.
    GitBlob,
    /// A file inside a partition image of a stock firmware.
    StockFile,
    /// A whole partition image of an image archive.
    WholeImage,
}

impl SourceUse {
    /// Whether this use can fetch from `source`, judged by its kind.
    #[must_use]
    pub fn is_met_by(self, source: &Source) -> bool {
        matches!(
            (self, source),
            (Self::GitBlob, Source::Git(_))
                | (
                    Self::StockFile,
                    Source::OtaPackage(_) | Source::ImageArchive { .. }
                )
                | (Self::WholeImage, Source::ImageArchive { .. })
        )
    }
}

impl fmt::Display for SourceUse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::GitBlob => "a git repository",
            Self::StockFile => "an OTA package or an image archive",
            Self::WholeImage => "an image archive",
        })
    }
}

/// A git repository on GitHub at one commit.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "tsify", derive(tsify::Tsify))]
#[serde(deny_unknown_fields)]
pub struct GitRepository {
    /// The repository, in the form used by GitHub.
    pub repository: RepositoryName,
    /// The commit from which files are fetched.
    pub commit: GitCommit,
}

impl Ord for GitRepository {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.repository
            .cmp(&other.repository)
            .then_with(|| self.commit.cmp(&other.commit))
    }
}

impl PartialOrd for GitRepository {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl GitRepository {
    /// The address from which GitHub sends the file at `path` in the commit.
    #[must_use]
    pub fn address(&self, path: &RepositoryPath) -> String {
        self.address_with_prefix(RAW_CONTENT_PREFIX, path)
    }

    /// The address from which GitHub sends the Git LFS object of the file at `path` in the commit.
    #[must_use]
    pub fn lfs_address(&self, path: &RepositoryPath) -> String {
        self.address_with_prefix(LFS_CONTENT_PREFIX, path)
    }

    /// The address, ending in `/`, under which GitHub sends the files of the commit.
    #[must_use]
    pub fn commit_address(&self) -> String {
        self.commit_address_with_prefix(RAW_CONTENT_PREFIX)
    }

    /// The address, ending in `/`, under which GitHub sends the Git LFS objects of the commit.
    #[must_use]
    pub fn lfs_commit_address(&self) -> String {
        self.commit_address_with_prefix(LFS_CONTENT_PREFIX)
    }

    fn commit_address_with_prefix(&self, prefix: &str) -> String {
        format!("{prefix}{}/{}/", self.repository, self.commit)
    }

    fn address_with_prefix(&self, prefix: &str, path: &RepositoryPath) -> String {
        let path = path
            .names()
            .map(|name| utf8_percent_encode(name, PATH_NAME).to_string())
            .collect::<Vec<_>>()
            .join("/");
        format!("{}{path}", self.commit_address_with_prefix(prefix))
    }
}

#[cfg(test)]
mod tests {
    use super::Source;

    const PACKAGE: &str = r#""file_name": "full.zip", "address": "https://example.com/full.zip",
        "sha256": "0000000000000000000000000000000000000000000000000000000000000000", "size": 7"#;

    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

    #[test]
    fn each_kind_of_source_reads_back_as_written() {
        for text in [
            format!(r#"{{"kind": "git", "repository": "maker/vendor", "commit": "{COMMIT}"}}"#),
            format!(r#"{{"kind": "ota_package", {PACKAGE}}}"#),
            format!(r#"{{"kind": "image_archive", "parts": [{{{PACKAGE}}}, {{{PACKAGE}}}]}}"#),
        ] {
            let source: Source = serde_json::from_str(&text).unwrap();
            let written = serde_json::to_string(&source).unwrap();
            assert_eq!(serde_json::from_str::<Source>(&written).unwrap(), source);
        }
    }

    #[test]
    fn a_package_with_an_unknown_field_is_refused() {
        let text = format!(r#"{{"kind": "ota_package", "extra": 1, {PACKAGE}}}"#);
        assert!(serde_json::from_str::<Source>(&text).is_err());
    }
}
