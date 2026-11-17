// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-or-later

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::error::Error;
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use blob_fixups::Fixup;
use release::{
    GitCommit, ImagePath, InvalidText, PartitionName, RepositoryName, RepositoryPath, Source,
    SourceIndex, StockFirmware, StockPackage, StockPackageAddress,
};
use serde::Deserialize;
use sha256::Sha256Digest;

use crate::error::CommandError;
use crate::files::read_text;

#[cfg(test)]
mod tests;

const GITHUB_ADDRESS: &str = "https://github.com/";

const CLONE_ADDRESS_SUFFIX: &str = ".git";

const ROOT_PARTITION: &str = "system";

const IMAGE_FILE_SUFFIX: &str = ".img";

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(try_from = "u32")]
enum UnfreeFilesFormat {
    Third,
}

impl TryFrom<u32> for UnfreeFilesFormat {
    type Error = UnknownFormat;

    fn try_from(version: u32) -> Result<Self, Self::Error> {
        match version {
            3 => Ok(Self::Third),
            version => Err(UnknownFormat(version)),
        }
    }
}

#[derive(Debug)]
struct UnknownFormat(u32);

impl fmt::Display for UnknownFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "format {} is not format 3", self.0)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UnfreeFilesDocument {
    format: UnfreeFilesFormat,
    sources: Vec<NamedSource>,
    files: Vec<ListedFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NamedSource {
    name: String,
    git: Option<GitSource>,
    archive: Option<StockPackageArchive>,
    image_archive: Option<ImageArchiveSource>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GitSource {
    url: String,
    commit: GitCommit,
}

struct GitHubRepository(RepositoryName);

impl TryFrom<String> for GitHubRepository {
    type Error = NotGitHubRepository;

    fn try_from(address: String) -> Result<Self, Self::Error> {
        address
            .strip_prefix(GITHUB_ADDRESS)
            .filter(|name| !name.ends_with(CLONE_ADDRESS_SUFFIX))
            .and_then(|name| RepositoryName::from_str(name).ok())
            .map(Self)
            .ok_or(NotGitHubRepository(address))
    }
}

struct NotGitHubRepository(String);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StockPackageArchive {
    url: StockPackageAddress,
    sha256: Sha256Digest,
    size: u64,
}

impl From<StockPackageArchive> for StockPackage {
    fn from(archive: StockPackageArchive) -> Self {
        Self {
            file_name: archive.url.file_name(),
            address: archive.url,
            sha256: archive.sha256,
            size: archive.size,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImageArchiveSource {
    parts: Vec<StockPackageArchive>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListedFile {
    partition: String,
    path: String,
    tree: PathBuf,
    source: String,
    source_path: RepositoryPath,
    source_sha256: Sha256Digest,
    source_size: Option<u64>,
    delta: Option<PathBuf>,
    #[serde(default)]
    fixups: Vec<Fixup>,
    installed_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum UnfreeLocation {
    InImage(PartitionName, ImagePath),
    WholeImage(PartitionName),
}

impl UnfreeLocation {
    fn read(partition: &str, path: &str) -> Result<Self, InvalidText> {
        match (partition.strip_suffix(IMAGE_FILE_SUFFIX), path) {
            (Some(image_partition), "") => {
                Ok(Self::WholeImage(PartitionName::from_str(image_partition)?))
            }
            _ => Ok(Self::InImage(
                PartitionName::from_str(partition)?,
                ImagePath::from_str(path)?,
            )),
        }
    }
}

impl fmt::Display for UnfreeLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InImage(partition, path) => write!(f, "{path} of the {partition} image"),
            Self::WholeImage(partition) => write!(f, "the whole {partition} image"),
        }
    }
}

#[derive(Clone, Copy)]
enum SourceKind {
    Git(SourceIndex),
    Archive,
}

pub(crate) enum UnfreeOrigin {
    Git {
        source: SourceIndex,
        path: RepositoryPath,
    },
    Stock {
        partition: PartitionName,
        path: ImagePath,
    },
}

pub(crate) struct UnfreeImage {
    pub source: SourceIndex,
    pub path: RepositoryPath,
    pub source_sha256: Sha256Digest,
}

pub(crate) struct ListedUnfreeFile {
    pub origin: UnfreeOrigin,
    pub tree: PathBuf,
    pub source_sha256: Sha256Digest,
    pub edit: Option<TreeEdit>,
    pub installed_sha256: Sha256Digest,
}

pub(crate) enum TreeEdit {
    Delta(TreeDelta),
    Fixups {
        fixups: Vec<Fixup>,
        source_size: u64,
    },
}

pub(crate) struct TreeDelta {
    pub path: PathBuf,
    pub source_size: u64,
}

pub(crate) struct UnfreeFiles {
    sources: Vec<Source>,
    stock_firmware: Option<StockFirmware>,
    files: BTreeMap<(PartitionName, ImagePath), ListedUnfreeFile>,
    images: BTreeMap<PartitionName, UnfreeImage>,
}

impl UnfreeFiles {
    pub(crate) fn read(path: &Path) -> Result<Self, CommandError> {
        Self::from_json(&read_text(path)?).map_err(|source| CommandError::UnfreeFiles {
            path: path.to_owned(),
            source,
        })
    }

    fn from_json(text: &str) -> Result<Self, UnfreeFilesError> {
        let UnfreeFilesDocument {
            format: UnfreeFilesFormat::Third,
            sources: named_sources,
            files: listed_files,
        } = serde_json::from_str(text).map_err(UnfreeFilesError::Json)?;
        let mut by_name = BTreeMap::new();
        for source in named_sources {
            match by_name.entry(source.name.clone()) {
                Entry::Vacant(entry) => {
                    let _first_of_name = entry.insert(source);
                }
                Entry::Occupied(_) => {
                    return Err(UnfreeFilesError::DuplicateSource { name: source.name });
                }
            }
        }
        let mut sources = Vec::new();
        let mut stock_firmware = None;
        let mut kinds = BTreeMap::new();
        for (name, source) in by_name {
            let kind = match (source.git, source.archive, source.image_archive) {
                (Some(git), None, None) => {
                    let GitHubRepository(repository) = GitHubRepository::try_from(git.url)
                        .map_err(|NotGitHubRepository(url)| UnfreeFilesError::NotGitHub {
                            name: name.clone(),
                            url,
                        })?;
                    sources.push(Source {
                        repository,
                        commit: git.commit,
                    });
                    SourceKind::Git(SourceIndex(sources.len() - 1))
                }
                (None, Some(archive), None) => set_firmware(
                    &mut stock_firmware,
                    StockFirmware::OtaPackage(archive.into()),
                    &name,
                )?,
                (None, None, Some(images)) => set_firmware(
                    &mut stock_firmware,
                    StockFirmware::ImageArchive {
                        parts: images.parts.into_iter().map(StockPackage::from).collect(),
                    },
                    &name,
                )?,
                _ => return Err(UnfreeFilesError::SourceKind { name }),
            };
            let _first_of_name = kinds.insert(name, kind);
        }
        let mut files = Self {
            sources,
            stock_firmware,
            files: BTreeMap::new(),
            images: BTreeMap::new(),
        };
        for listed in listed_files {
            let kind = kinds.get(&listed.source).copied().ok_or_else(|| {
                UnfreeFilesError::UnknownSource {
                    name: listed.source.clone(),
                }
            })?;
            let location =
                UnfreeLocation::read(&listed.partition, &listed.path).map_err(|source| {
                    UnfreeFilesError::Location {
                        partition: listed.partition.clone(),
                        path: listed.path.clone(),
                        source,
                    }
                })?;
            match location {
                UnfreeLocation::InImage(partition, path) => {
                    files.add_file(partition, path, kind, listed)?;
                }
                UnfreeLocation::WholeImage(partition) => {
                    files.add_image(partition, &kind, listed)?;
                }
            }
        }
        Ok(files)
    }

    fn add_file(
        &mut self,
        partition: PartitionName,
        path: ImagePath,
        kind: SourceKind,
        listed: ListedFile,
    ) -> Result<(), UnfreeFilesError> {
        let origin = match kind {
            SourceKind::Git(source) => UnfreeOrigin::Git {
                source,
                path: listed.source_path,
            },
            SourceKind::Archive => {
                let (partition, path) =
                    image_location(listed.source_path.as_str()).map_err(|source| {
                        UnfreeFilesError::StockPath {
                            path: listed.source_path.clone(),
                            source,
                        }
                    })?;
                UnfreeOrigin::Stock { partition, path }
            }
        };
        let edit = match (listed.delta, listed.fixups.is_empty(), listed.source_size) {
            (None, true, _) => None,
            (_, _, None) => {
                return Err(UnfreeFilesError::EditWithoutSourceSize { tree: listed.tree });
            }
            (Some(path), true, Some(source_size)) => {
                Some(TreeEdit::Delta(TreeDelta { path, source_size }))
            }
            (None, false, Some(source_size)) if matches!(origin, UnfreeOrigin::Stock { .. }) => {
                Some(TreeEdit::Fixups {
                    fixups: listed.fixups,
                    source_size,
                })
            }
            _ => return Err(UnfreeFilesError::FixupsNotMadeByPage { tree: listed.tree }),
        };
        let file = ListedUnfreeFile {
            origin,
            tree: listed.tree,
            source_sha256: listed.source_sha256,
            edit,
            installed_sha256: listed.installed_sha256,
        };
        match self.files.entry((partition, path)) {
            Entry::Vacant(entry) => {
                let _first_of_path = entry.insert(file);
                Ok(())
            }
            Entry::Occupied(entry) => {
                let (partition, path) = entry.key().clone();
                Err(UnfreeFilesError::DuplicateFile {
                    location: UnfreeLocation::InImage(partition, path),
                })
            }
        }
    }

    fn add_image(
        &mut self,
        partition: PartitionName,
        kind: &SourceKind,
        listed: ListedFile,
    ) -> Result<(), UnfreeFilesError> {
        let &SourceKind::Git(source) = kind else {
            return Err(UnfreeFilesError::ImageFromArchive {
                partition,
                name: listed.source,
            });
        };
        let image = UnfreeImage {
            source,
            path: listed.source_path,
            source_sha256: listed.source_sha256,
        };
        match self.images.entry(partition) {
            Entry::Vacant(entry) => {
                let _first_of_partition = entry.insert(image);
                Ok(())
            }
            Entry::Occupied(entry) => Err(UnfreeFilesError::DuplicateFile {
                location: UnfreeLocation::WholeImage(entry.key().clone()),
            }),
        }
    }

    pub(crate) fn sources(&self) -> &[Source] {
        &self.sources
    }

    pub(crate) fn stock_firmware(&self) -> Option<&StockFirmware> {
        self.stock_firmware.as_ref()
    }

    pub(crate) fn take(
        &mut self,
        partition: &PartitionName,
        path: &ImagePath,
    ) -> Option<ListedUnfreeFile> {
        self.files.remove(&(partition.clone(), path.clone()))
    }

    pub(crate) fn take_image(&mut self, partition: &PartitionName) -> Option<UnfreeImage> {
        self.images.remove(partition)
    }

    pub(crate) fn check_all_found(&self, path: &Path) -> Result<(), CommandError> {
        let files = self
            .files
            .keys()
            .map(|(partition, path)| UnfreeLocation::InImage(partition.clone(), path.clone()));
        let images = self.images.keys().cloned().map(UnfreeLocation::WholeImage);
        match files.chain(images).next() {
            None => Ok(()),
            Some(location) => Err(CommandError::UnfreeFiles {
                path: path.to_owned(),
                source: UnfreeFilesError::NotInImage { location },
            }),
        }
    }
}

#[derive(Debug)]
pub(crate) enum UnfreeFilesError {
    Json(serde_json::Error),
    DuplicateSource {
        name: String,
    },
    SourceKind {
        name: String,
    },
    NotGitHub {
        name: String,
        url: String,
    },
    SeveralArchives {
        name: String,
    },
    UnknownSource {
        name: String,
    },
    EditWithoutSourceSize {
        tree: PathBuf,
    },
    FixupsNotMadeByPage {
        tree: PathBuf,
    },
    Location {
        partition: String,
        path: String,
        source: InvalidText,
    },
    StockPath {
        path: RepositoryPath,
        source: InvalidText,
    },
    ImageFromArchive {
        partition: PartitionName,
        name: String,
    },
    DuplicateFile {
        location: UnfreeLocation,
    },
    ImageDiffers {
        partition: PartitionName,
        source_sha256: Sha256Digest,
        image_sha256: Sha256Digest,
    },
    NotInImage {
        location: UnfreeLocation,
    },
}

impl UnfreeFilesError {
    pub(crate) fn next_step(&self) -> &'static str {
        match self {
            Self::Json(_) => {
                "Check the public_source declarations of the build against the format of \
                 unfree-files.json, then build again."
            }
            Self::SourceKind { .. } => {
                "Give the public_source either a git repository and a commit, an archive or the \
                 parts of an image archive, then build again."
            }
            Self::NotGitHub { .. } => {
                "Declare the public_source as a repository on GitHub, then build again."
            }
            Self::SeveralArchives { .. } => {
                "List files from one archive source only, then build again."
            }
            Self::StockPath { .. } => {
                "Give each file of the archive source its path inside the stock firmware, starting \
                 with its partition, then build again."
            }
            Self::Location { .. } => {
                "List each unfree file by its partition and its path in the image, and each radio \
                 file by the name <partition>.img with an empty path, then build again."
            }
            Self::ImageFromArchive { .. } => {
                "Declare the public_source of the radio file as a git repository, then build again."
            }
            Self::ImageDiffers { .. } => {
                "Declare a public_source that has the radio file installed by the build, then \
                 build again."
            }
            Self::NotInImage { .. } => {
                "Fix the partition and the path of the public_source of the file, then build again."
            }
            Self::FixupsNotMadeByPage { .. } => {
                "List fixups only for a file of an archive or image archive source without a delta \
                 file. For any other file, remove the fixups and write its delta file again with \
                 fetch-public-sources write-deltas, then build again."
            }
            Self::DuplicateSource { .. }
            | Self::UnknownSource { .. }
            | Self::EditWithoutSourceSize { .. }
            | Self::DuplicateFile { .. } => {
                "This is a defect of the writer of unfree-files.json in the ROM build. Report it \
                 with this message."
            }
        }
    }
}

impl fmt::Display for UnfreeFilesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(source) => write!(f, "it is not a list of unfree files: {source}"),
            Self::DuplicateSource { name } => write!(f, "it lists the source {name} twice"),
            Self::SourceKind { name } => {
                write!(
                    f,
                    "the source {name} needs exactly one of git, archive and image_archive"
                )
            }
            Self::NotGitHub { name, url } => write!(
                f,
                "the git source {name} is {url:?}, which is not \
                 {GITHUB_ADDRESS}ORGANIZATION/NAME without {CLONE_ADDRESS_SUFFIX}, and the page \
                 fetches files only from repositories on GitHub"
            ),
            Self::SeveralArchives { name } => write!(
                f,
                "the source {name} is a second archive, and a dist package reads one stock \
                 firmware at most"
            ),
            Self::UnknownSource { name } => write!(f, "it lists no source {name}"),
            Self::EditWithoutSourceSize { tree } => write!(
                f,
                "it lists a delta file or fixups for {} and no source_size",
                tree.display()
            ),
            Self::FixupsNotMadeByPage { tree } => write!(
                f,
                "it lists fixups for {}, and the page makes fixups only on a stock file without a \
                 delta file",
                tree.display()
            ),
            Self::Location {
                partition,
                path,
                source,
            } => write!(f, "it lists the file {path:?} of {partition:?}: {source}"),
            Self::StockPath { path, source } => {
                write!(f, "the stock firmware path {path}: {source}")
            }
            Self::ImageFromArchive { partition, name } => write!(
                f,
                "the whole {partition} image comes from the archive source {name}, and the page \
                 reads only files inside the images of a stock firmware"
            ),
            Self::DuplicateFile { location } => write!(f, "it lists {location} twice"),
            Self::ImageDiffers {
                partition,
                source_sha256,
                image_sha256,
            } => write!(
                f,
                "it lists the SHA-256 {source_sha256} for the whole {partition} image, and the \
                 image of the build has {image_sha256}"
            ),
            Self::NotInImage {
                location: location @ UnfreeLocation::InImage(..),
            } => write!(
                f,
                "it lists {location}, which no image built by the page has"
            ),
            Self::NotInImage {
                location: location @ UnfreeLocation::WholeImage(_),
            } => write!(
                f,
                "it lists {location}, which the build neither flashes nor writes into the payload"
            ),
        }
    }
}

impl Error for UnfreeFilesError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Json(source) => Some(source),
            Self::StockPath { source, .. } | Self::Location { source, .. } => Some(source),
            Self::DuplicateSource { .. }
            | Self::SourceKind { .. }
            | Self::NotGitHub { .. }
            | Self::SeveralArchives { .. }
            | Self::UnknownSource { .. }
            | Self::EditWithoutSourceSize { .. }
            | Self::FixupsNotMadeByPage { .. }
            | Self::ImageFromArchive { .. }
            | Self::DuplicateFile { .. }
            | Self::ImageDiffers { .. }
            | Self::NotInImage { .. } => None,
        }
    }
}

fn set_firmware(
    stock_firmware: &mut Option<StockFirmware>,
    firmware: StockFirmware,
    name: &str,
) -> Result<SourceKind, UnfreeFilesError> {
    match stock_firmware.replace(firmware) {
        None => Ok(SourceKind::Archive),
        Some(_) => Err(UnfreeFilesError::SeveralArchives {
            name: name.to_owned(),
        }),
    }
}

fn image_location(device_path: &str) -> Result<(PartitionName, ImagePath), InvalidText> {
    let (mount_point, rest) = device_path.split_once('/').unwrap_or((device_path, ""));
    let partition = PartitionName::from_str(mount_point)?;
    let path = match partition.as_str() {
        ROOT_PARTITION => device_path,
        _ => rest,
    };
    Ok((partition, ImagePath::from_str(path)?))
}
