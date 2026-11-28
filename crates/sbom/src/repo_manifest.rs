// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::fmt;
use std::io::Read;

use git_commit::GitCommit;
use serde::Deserialize;
use serde::de::IgnoredAny;

use crate::SbomError;
use crate::spdx::GitAddress;

pub(crate) const REPO_MANIFEST_ARGUMENTS: [&str; 3] = ["manifest", "-r", "--format=json"];

/// Which manifests repo lists the projects of.
#[derive(Clone, Copy, Debug)]
pub enum ManifestListing {
    /// The manifest with its local manifests.
    WithLocalManifests,
    /// The manifest without its local manifests.
    MainManifestOnly,
}

impl ManifestListing {
    /// The arguments of repo that print the manifest that `RepoManifest::from_reader` reads.
    pub fn repo_arguments(self) -> impl Iterator<Item = &'static str> {
        let local_manifests_option = match self {
            Self::WithLocalManifests => None,
            Self::MainManifestOnly => Some("--no-local-manifests"),
        };
        REPO_MANIFEST_ARGUMENTS
            .into_iter()
            .chain(local_manifests_option)
    }
}

#[derive(Debug, Deserialize)]
struct RepoManifestJson {
    #[serde(rename = "remote")]
    remotes: Vec<Remote>,
    #[serde(default)]
    default: ManifestDefault,
    #[serde(rename = "project")]
    projects: Vec<Project>,
    #[serde(default, rename = "submanifest")]
    submanifests: Vec<IgnoredAny>,
}

/// The manifest that repo writes with `ManifestListing::repo_arguments`: every project of the
/// listed manifests, with the commit checked out in it as its revision.
#[derive(Debug)]
pub struct RepoManifest {
    fetch_addresses: BTreeMap<RemoteName, String>,
    default_remote: Option<RemoteName>,
    projects: Vec<Project>,
}

#[derive(Debug, Deserialize)]
struct Remote {
    name: RemoteName,
    fetch: String,
}

#[derive(Debug, Default, Deserialize)]
struct ManifestDefault {
    remote: Option<RemoteName>,
}

#[derive(Debug, Deserialize)]
struct Project {
    name: String,
    path: Option<String>,
    remote: Option<RemoteName>,
    revision: GitCommit,
    #[serde(default, rename = "project")]
    subprojects: Vec<Project>,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Deserialize)]
#[serde(transparent)]
pub struct RemoteName(String);

impl fmt::Display for RemoteName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

pub(crate) struct Repository {
    pub path: String,
    pub commit: GitCommit,
    pub address: GitAddress,
}

/// repo joins the name and the path of a subproject to those of its parent project
/// (`_JoinName` and `_JoinRelpath` in repo's `manifest_xml.py`, checked 2026-11-24).
struct TreePlace {
    name: String,
    path: String,
}

impl TreePlace {
    fn of_project(project: &Project, parent: Option<&Self>) -> Self {
        let path = project.path.as_deref().unwrap_or(&project.name);
        match parent {
            None => Self {
                name: project.name.clone(),
                path: path.to_owned(),
            },
            Some(parent) => Self {
                name: format!("{}/{}", parent.name, project.name),
                path: format!("{}/{path}", parent.path),
            },
        }
    }
}

impl RepoManifest {
    /// # Errors
    ///
    /// Fails when the input is not the JSON document that repo writes with
    /// `ManifestListing::repo_arguments`, when the revision of a project is not a commit, when the manifest declares a
    /// remote twice or when it has submanifests, whose projects repo does not list.
    pub fn from_reader(reader: impl Read) -> Result<Self, SbomError> {
        let json: RepoManifestJson =
            serde_json::from_reader(reader).map_err(SbomError::ReadManifestJson)?;
        if !json.submanifests.is_empty() {
            return Err(SbomError::Submanifests);
        }
        let mut fetch_addresses = BTreeMap::new();
        for remote in json.remotes {
            match fetch_addresses.entry(remote.name) {
                Entry::Vacant(entry) => {
                    let _fetch: &mut String = entry.insert(remote.fetch);
                }
                Entry::Occupied(entry) => {
                    return Err(SbomError::DuplicateRemote {
                        remote: entry.key().clone(),
                    });
                }
            }
        }
        Ok(Self {
            fetch_addresses,
            default_remote: json.default.remote,
            projects: json.projects,
        })
    }

    pub(crate) fn repositories(&self) -> Result<Vec<Repository>, SbomError> {
        let mut repositories = Vec::new();
        self.collect_repositories(&self.projects, None, &mut repositories)?;
        Ok(repositories)
    }

    fn collect_repositories(
        &self,
        projects: &[Project],
        parent: Option<&TreePlace>,
        repositories: &mut Vec<Repository>,
    ) -> Result<(), SbomError> {
        for project in projects {
            let place = TreePlace::of_project(project, parent);
            repositories.push(Repository {
                address: self.remote_address(project, &place)?.join(&place.name),
                path: place.path.clone(),
                commit: project.revision.clone(),
            });
            self.collect_repositories(&project.subprojects, Some(&place), repositories)?;
        }
        Ok(())
    }

    fn remote_address(
        &self,
        project: &Project,
        place: &TreePlace,
    ) -> Result<GitAddress, SbomError> {
        let remote = project
            .remote
            .as_ref()
            .or(self.default_remote.as_ref())
            .ok_or_else(|| SbomError::ProjectWithoutRemote {
                project: place.name.clone(),
            })?;
        let fetch = self
            .fetch_addresses
            .get(remote)
            .ok_or_else(|| SbomError::UnknownRemote {
                project: place.name.clone(),
                remote: remote.clone(),
            })?;
        GitAddress::parse(fetch).ok_or_else(|| SbomError::RemoteWithoutGitTransport {
            remote: remote.clone(),
            fetch: fetch.clone(),
        })
    }
}
