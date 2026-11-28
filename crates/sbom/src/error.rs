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

/// Why the SBOM of a source tree cannot be written.
#[derive(Debug)]
pub enum SbomError {
    /// The JSON manifest that repo prints cannot be read.
    ReadManifestJson(serde_json::Error),
    /// The manifest has submanifests, whose projects repo does not list in it.
    Submanifests,
    /// The manifest declares a remote twice.
    DuplicateRemote {
        /// The name of the remote.
        remote: RemoteName,
    },
    /// A project has no remote, and the manifest has no default remote.
    ProjectWithoutRemote {
        /// The name of the project.
        project: String,
    },
    /// A project uses a remote that the manifest does not declare.
    UnknownRemote {
        /// The name of the project.
        project: String,
        /// The name of the remote.
        remote: RemoteName,
    },
    /// The fetch address of a remote does not start with one of the git transports listed by SPDX.
    RemoteWithoutGitTransport {
        /// The name of the remote.
        remote: RemoteName,
        /// The fetch address.
        fetch: String,
    },
    /// The SBOM cannot be written as JSON.
    WriteDocument(serde_json::Error),
}

impl SbomError {
    /// What the person who runs the build does about this error.
    #[must_use]
    pub fn next_step(&self) -> &'static str {
        match self {
            Self::ReadManifestJson(_) => &READ_MANIFEST_JSON_NEXT_STEP,
            Self::DuplicateRemote { .. }
            | Self::ProjectWithoutRemote { .. }
            | Self::UnknownRemote { .. } => {
                "Correct the remotes in the manifest or its local manifests, so that every project \
                 uses a remote that is declared once, then run the command again."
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
                 the git transports git://, https://, http:// and ssh:// listed by SPDX"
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
