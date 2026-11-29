// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::error::Error;
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use blob_fixups::Fixup;
use release::{
    GitCommit, GitRepository, ImagePath, InvalidText, PartitionName, RepositoryName,
    RepositoryPath, Source, SourceIndex, StockPackage, StockPackageAddress, StockSpan,
};
use serde::Deserialize;
use sha256::Sha256Digest;

use crate::error::CommandError;
use crate::files::read_text;

mod stock_file_spans;
#[cfg(test)]
mod tests;

pub(crate) use stock_file_spans::StockFileSpansError;

const GITHUB_ADDRESS: &str = "https://github.com/";

const CLONE_ADDRESS_SUFFIX: &str = ".git";

/// The partition whose image is the root of the phone, so a path in it is the path on the phone.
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
    /// The location in a stock firmware that `source_path` names: a path on the phone without a
    /// leading slash, or a partition name alone for the whole image of the partition.
    fn in_stock_firmware(source_path: &str) -> Result<Self, InvalidText> {
        let Some((partition, path)) = source_path.split_once('/') else {
            return Ok(Self::WholeImage(PartitionName::from_str(source_path)?));
        };
        let partition = PartitionName::from_str(partition)?;
        let path = match partition.as_str() {
            ROOT_PARTITION => source_path,
            _ => path,
        };
        Ok(Self::InImage(partition, ImagePath::from_str(path)?))
    }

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

pub(crate) enum UnfreeOrigin {
    Git {
        source: SourceIndex,
        path: RepositoryPath,
    },
    Stock {
        source: SourceIndex,
        partition: PartitionName,
        path: ImagePath,
        stock_span: Option<StockSpan>,
    },
}

pub(crate) enum UnfreeImageOrigin {
    Git {
        source: SourceIndex,
        path: RepositoryPath,
    },
    Stock {
        source: SourceIndex,
        partition: PartitionName,
    },
}

pub(crate) struct UnfreeImage {
    pub origin: UnfreeImageOrigin,
    pub source_sha256: Sha256Digest,
}

pub(crate) struct ListedUnfreeFile {
    pub origin: UnfreeOrigin,
    pub source_path: RepositoryPath,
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
        let mut indexes = BTreeMap::new();
        for (name, source) in by_name {
            sources.push(match (source.git, source.archive, source.image_archive) {
                (Some(git), None, None) => {
                    let GitHubRepository(repository) = GitHubRepository::try_from(git.url)
                        .map_err(|NotGitHubRepository(url)| UnfreeFilesError::NotGitHub {
                            name: name.clone(),
                            url,
                        })?;
                    Source::Git(GitRepository {
                        repository,
                        commit: git.commit,
                    })
                }
                (None, Some(archive), None) => Source::OtaPackage(archive.into()),
                (None, None, Some(images)) => Source::ImageArchive {
                    parts: images.parts.into_iter().map(StockPackage::from).collect(),
                },
                _ => return Err(UnfreeFilesError::SourceKind { name }),
            });
            let _first_of_name = indexes.insert(name, SourceIndex(sources.len() - 1));
        }
        let mut files = Self {
            sources,
            files: BTreeMap::new(),
            images: BTreeMap::new(),
        };
        for listed in listed_files {
            let source = indexes.get(&listed.source).copied().ok_or_else(|| {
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
                    files.add_file(partition, path, source, listed)?;
                }
                UnfreeLocation::WholeImage(partition) => {
                    files.add_image(partition, source, listed)?;
                }
            }
        }
        Ok(files)
    }

    fn add_file(
        &mut self,
        partition: PartitionName,
        path: ImagePath,
        source: SourceIndex,
        listed: ListedFile,
    ) -> Result<(), UnfreeFilesError> {
        let origin = match &self.sources[source.0] {
            Source::Git(_) => UnfreeOrigin::Git {
                source,
                path: listed.source_path.clone(),
            },
            Source::OtaPackage(_) | Source::ImageArchive { .. } => {
                match stock_location(&listed.source_path)? {
                    UnfreeLocation::InImage(partition, path) => UnfreeOrigin::Stock {
                        source,
                        partition,
                        path,
                        stock_span: None,
                    },
                    UnfreeLocation::WholeImage(_) => {
                        return Err(UnfreeFilesError::StockFileIsWholeImage {
                            tree: listed.tree,
                            path: listed.source_path,
                        });
                    }
                }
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
            source_path: listed.source_path,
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
        source: SourceIndex,
        listed: ListedFile,
    ) -> Result<(), UnfreeFilesError> {
        let origin = match &self.sources[source.0] {
            Source::Git(_) => UnfreeImageOrigin::Git {
                source,
                path: listed.source_path,
            },
            Source::ImageArchive { .. } => match stock_location(&listed.source_path)? {
                UnfreeLocation::WholeImage(stock_partition) => UnfreeImageOrigin::Stock {
                    source,
                    partition: stock_partition,
                },
                UnfreeLocation::InImage(..) => {
                    return Err(UnfreeFilesError::ImageInsideImage {
                        partition,
                        path: listed.source_path,
                    });
                }
            },
            Source::OtaPackage(_) => {
                return Err(UnfreeFilesError::ImageFromOtaPackage {
                    partition,
                    name: listed.source,
                });
            }
        };
        let image = UnfreeImage {
            origin,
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
    StockFileIsWholeImage {
        tree: PathBuf,
        path: RepositoryPath,
    },
    ImageInsideImage {
        partition: PartitionName,
        path: RepositoryPath,
    },
    ImageFromOtaPackage {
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
            Self::StockPath { .. } | Self::StockFileIsWholeImage { .. } => {
                "Give each file of the archive source its path inside the stock firmware, starting \
                 with its partition, then build again."
            }
            Self::Location { .. } => {
                "List each unfree file by its partition and its path in the image, and each radio \
                 file by the name <partition>.img with an empty path, then build again."
            }
            Self::ImageInsideImage { .. } => {
                "Name the image of the radio file in the image archive by its partition alone, \
                 then build again."
            }
            Self::ImageFromOtaPackage { .. } => {
                "Declare the public_source of the radio file as a git repository or an image \
                 archive, then build again."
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
            Self::StockFileIsWholeImage { tree, path } => write!(
                f,
                "{} comes from {path} of a stock firmware, which names a whole partition image \
                 and not a file inside one",
                tree.display()
            ),
            Self::ImageInsideImage { partition, path } => write!(
                f,
                "the whole {partition} image comes from {path}, a file inside an image of the \
                 image archive, and a radio file comes from the whole image that its partition \
                 alone names"
            ),
            Self::ImageFromOtaPackage { partition, name } => write!(
                f,
                "the whole {partition} image comes from the OTA package {name}, and the page \
                 reads whole images only from a git repository or an image archive"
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
            | Self::UnknownSource { .. }
            | Self::EditWithoutSourceSize { .. }
            | Self::FixupsNotMadeByPage { .. }
            | Self::StockFileIsWholeImage { .. }
            | Self::ImageInsideImage { .. }
            | Self::ImageFromOtaPackage { .. }
            | Self::DuplicateFile { .. }
            | Self::ImageDiffers { .. }
            | Self::NotInImage { .. } => None,
        }
    }
}

fn stock_location(source_path: &RepositoryPath) -> Result<UnfreeLocation, UnfreeFilesError> {
    UnfreeLocation::in_stock_firmware(source_path.as_str()).map_err(|source| {
        UnfreeFilesError::StockPath {
            path: source_path.clone(),
            source,
        }
    })
}
