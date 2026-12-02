// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::env;
use std::error::Error;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

use sbom::{Created, DocumentCreation, ManifestListing, RepoManifest, RepositorySbom, SbomError};

use crate::error::{BuildFileFault, CommandError};
use crate::target_files::{BUILD_DATE, SYSTEM_BUILD_PROP, TargetFiles};

const CREATOR_TOOL: &str = concat!(env!("CARGO_PKG_NAME"), "-", env!("CARGO_PKG_VERSION"));
const REPO_DIRECTORY: &str = ".repo";
const REPO_SCRIPT_IN_REPO_DIRECTORY: &str = "repo/repo";

pub(crate) fn repository_sbom_json(target: &TargetFiles) -> Result<String, CommandError> {
    let repo = RepoScript::find().map_err(CommandError::Repositories)?;
    let manifest = repo
        .list(ManifestListing::WithLocalManifests)
        .map_err(CommandError::Repositories)?;
    let main_manifest = repo
        .list(ManifestListing::MainManifestOnly)
        .map_err(CommandError::Repositories)?;
    let created =
        Created::from_unix_seconds(target.build.timestamp.seconds()).map_err(|source| {
            CommandError::BuildFile {
                file: PathBuf::from(SYSTEM_BUILD_PROP),
                fault: BuildFileFault::OutsideSbomYears {
                    key: BUILD_DATE,
                    source,
                },
            }
        })?;
    let creation = DocumentCreation {
        described_name: target.release_name.as_str(),
        created,
        creator_tool: CREATOR_TOOL,
    };
    RepositorySbom::new(&manifest, &main_manifest, &creation)
        .and_then(|sbom| sbom.to_json())
        .map_err(CommandError::Sbom)
}

struct RepoScript {
    top: PathBuf,
    script: PathBuf,
}

impl RepoScript {
    fn find() -> Result<Self, RepositoryListError> {
        let current = env::current_dir().map_err(RepositoryListError::ReadCurrentDirectory)?;
        let top = current
            .ancestors()
            .find(|directory| directory.join(REPO_DIRECTORY).is_dir())
            .map(Path::to_path_buf)
            .ok_or_else(|| RepositoryListError::OutsideTree {
                directory: current.clone(),
            })?;
        Ok(Self {
            script: top.join(REPO_DIRECTORY).join(REPO_SCRIPT_IN_REPO_DIRECTORY),
            top,
        })
    }

    fn list(&self, listing: ManifestListing) -> Result<RepoManifest, RepositoryListError> {
        let command = || RepoCommand {
            script: self.script.clone(),
            listing,
        };
        let output = Command::new(&self.script)
            .args(listing.repo_arguments())
            .env("REPO_TRACE", "0")
            .current_dir(&self.top)
            .stdin(Stdio::null())
            .stderr(Stdio::inherit())
            .output()
            .map_err(|source| match self.script.try_exists() {
                Ok(false) => RepositoryListError::NoRepoScript {
                    script: self.script.clone(),
                },
                Ok(true) | Err(_) => RepositoryListError::Start {
                    command: command(),
                    source,
                },
            })?;
        if !output.status.success() {
            return Err(RepositoryListError::Failed {
                command: command(),
                status: output.status,
            });
        }
        RepoManifest::from_reader(output.stdout.as_slice()).map_err(|source| {
            RepositoryListError::Manifest {
                command: command(),
                source,
            }
        })
    }
}

#[derive(Debug)]
pub(crate) struct RepoCommand {
    script: PathBuf,
    listing: ManifestListing,
}

impl fmt::Display for RepoCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.script.display())?;
        self.listing
            .repo_arguments()
            .try_for_each(|argument| write!(f, " {argument}"))
    }
}

#[derive(Debug)]
pub(crate) enum RepositoryListError {
    ReadCurrentDirectory(io::Error),
    OutsideTree {
        directory: PathBuf,
    },
    NoRepoScript {
        script: PathBuf,
    },
    Start {
        command: RepoCommand,
        source: io::Error,
    },
    Failed {
        command: RepoCommand,
        status: ExitStatus,
    },
    Manifest {
        command: RepoCommand,
        source: SbomError,
    },
}

impl RepositoryListError {
    pub(crate) fn next_step(&self) -> &'static str {
        match self {
            Self::ReadCurrentDirectory(_) => {
                "Check that this user may read the current directory, then run the command again."
            }
            Self::OutsideTree { .. } => {
                "Run dist-package in a directory of a source tree checked out with repo."
            }
            Self::NoRepoScript { .. } => {
                "Run repo init again in the top of the source tree, which checks repo out there, \
                 then run the command again."
            }
            Self::Start { .. } => {
                "Check that this user may run the repo script and that the interpreter named in \
                 its first line is installed, then run the command again."
            }
            Self::Failed { .. } => {
                "Fix the cause that repo printed above, then run the command again."
            }
            Self::Manifest { source, .. } => source.next_step(),
        }
    }
}

impl fmt::Display for RepositoryListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReadCurrentDirectory(source) => {
                write!(f, "the current directory cannot be read: {source}")
            }
            Self::OutsideTree { directory } => write!(
                f,
                "{} and the directories above it have no {REPO_DIRECTORY} directory, so repo \
                 cannot list the commit checked out in every repository",
                directory.display()
            ),
            Self::NoRepoScript { script } => write!(
                f,
                "{} is missing, so repo cannot list the commit checked out in every repository",
                script.display()
            ),
            Self::Start { command, source } => write!(f, "{command} cannot be started: {source}"),
            Self::Failed { command, status } => write!(f, "{command} stopped with {status}"),
            Self::Manifest { command, source } => write!(f, "the output of {command}: {source}"),
        }
    }
}

impl Error for RepositoryListError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ReadCurrentDirectory(source) | Self::Start { source, .. } => Some(source),
            Self::Manifest { source, .. } => Some(source),
            Self::OutsideTree { .. } | Self::NoRepoScript { .. } | Self::Failed { .. } => None,
        }
    }
}
