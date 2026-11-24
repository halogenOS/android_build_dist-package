// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::fmt;
use std::sync::LazyLock;

use failure_text::REPORT_DEFECT;

use crate::repo_manifest::{REPO_MANIFEST_ARGUMENTS, RemoteName};

static READ_MANIFEST_JSON_NEXT_STEP: LazyLock<String> = LazyLock::new(|| {
    format!(
        "Check that `repo {}` prints the manifest in the source tree that was built, then run \
         the command again.",
        REPO_MANIFEST_ARGUMENTS.join(" ")
    )
});

#[derive(Debug)]
pub enum SbomError {
    ReadManifestJson(serde_json::Error),
    Submanifests,
    DuplicateRemote { remote: RemoteName },
    ProjectWithoutRemote { project: String },
    UnknownRemote { project: String, remote: RemoteName },
    RemoteWithoutGitTransport { remote: RemoteName, fetch: String },
    WriteDocument(serde_json::Error),
}

impl SbomError {
    #[must_use]
    pub fn next_step(&self) -> &'static str {
        match self {
            Self::ReadManifestJson(_) => &READ_MANIFEST_JSON_NEXT_STEP,
            Self::DuplicateRemote { .. }
            | Self::ProjectWithoutRemote { .. }
            | Self::UnknownRemote { .. } => {
                "Correct the remotes in the manifest or its local manifests, so that every project \
                 names a remote that is declared once, then run the command again."
            }
            Self::Submanifests => {
                "Move the projects of the submanifests into the manifest or its local manifests, \
                 so that repo lists them."
            }
            Self::RemoteWithoutGitTransport { .. } => {
                "Give the remote a fetch address that starts with git://, https://, http:// or \
                 ssh://."
            }
            Self::WriteDocument(_) => REPORT_DEFECT,
        }
    }
}

impl fmt::Display for SbomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReadManifestJson(source) => {
                write!(f, "repo's JSON manifest cannot be read: {source}")
            }
            Self::Submanifests => write!(
                f,
                "the manifest has submanifests, and repo lists none of their projects in it"
            ),
            Self::DuplicateRemote { remote } => {
                write!(f, "the manifest declares the remote {remote} twice")
            }
            Self::ProjectWithoutRemote { project } => write!(
                f,
                "the project {project} has no remote, and the manifest has no default remote"
            ),
            Self::UnknownRemote { project, remote } => write!(
                f,
                "the project {project} is fetched from the remote {remote}, which the manifest \
                 does not declare"
            ),
            Self::RemoteWithoutGitTransport { remote, fetch } => write!(
                f,
                "the remote {remote} is fetched from {fetch:?}, which does not start with one of \
                 the git transports git://, https://, http:// and ssh:// that SPDX names"
            ),
            Self::WriteDocument(source) => {
                write!(f, "the SBOM cannot be written as JSON: {source}")
            }
        }
    }
}

impl Error for SbomError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ReadManifestJson(source) | Self::WriteDocument(source) => Some(source),
            Self::Submanifests
            | Self::DuplicateRemote { .. }
            | Self::ProjectWithoutRemote { .. }
            | Self::UnknownRemote { .. }
            | Self::RemoteWithoutGitTransport { .. } => None,
        }
    }
}
