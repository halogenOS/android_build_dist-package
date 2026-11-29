// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

//! `stock-file-spans.json`, written by `fetch-public-sources locate`: where each stock file of an
//! image archive source of `unfree-files.json` lies in its stock image.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::path::Path;

use release::{RepositoryPath, Source, SpanEndsBeforeStart, StockSpan};
use serde::Deserialize;
use sha256::Sha256Digest;

use super::{UnfreeFiles, UnfreeOrigin};
use crate::error::CommandError;
use crate::files::read_text;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(try_from = "u32")]
enum SpansFormat {
    First,
}

impl TryFrom<u32> for SpansFormat {
    type Error = UnknownSpansFormat;

    fn try_from(version: u32) -> Result<Self, Self::Error> {
        match version {
            1 => Ok(Self::First),
            version => Err(UnknownSpansFormat(version)),
        }
    }
}

#[derive(Debug)]
struct UnknownSpansFormat(u32);

impl fmt::Display for UnknownSpansFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "format {} is not format 1", self.0)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SpansDocument {
    format: SpansFormat,
    archives: Vec<SpannedArchive>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SpannedArchive {
    parts: Vec<Sha256Digest>,
    files: Vec<SpannedFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SpannedFile {
    path: RepositoryPath,
    sha256: Sha256Digest,
    inode: u64,
    start: u64,
    end: u64,
}

/// A stock file by the SHA-256 of each part of its image archive and its source path.
type SpannedFileKey = (Vec<Sha256Digest>, RepositoryPath);

struct ListedSpan {
    sha256: Sha256Digest,
    span: StockSpan,
}

impl UnfreeFiles {
    /// Gives each stock file of an image archive source the span that the spans file at `path`
    /// lists for the parts of its archive and its source path.
    pub(crate) fn attach_spans(&mut self, path: &Path) -> Result<(), CommandError> {
        self.attach_spans_of(&read_text(path)?)
            .map_err(|source| CommandError::StockFileSpans {
                path: path.to_owned(),
                source,
            })
    }

    fn attach_spans_of(&mut self, text: &str) -> Result<(), StockFileSpansError> {
        let SpansDocument {
            format: SpansFormat::First,
            archives,
        } = serde_json::from_str(text).map_err(StockFileSpansError::Json)?;
        let spans = spans_by_file(archives)?;
        let mut attached = BTreeSet::new();
        for file in self.files.values_mut() {
            let UnfreeOrigin::Stock {
                source, stock_span, ..
            } = &mut file.origin
            else {
                continue;
            };
            let Source::ImageArchive { parts } = &self.sources[source.0] else {
                continue;
            };
            let key = (
                parts.iter().map(|part| part.sha256).collect(),
                file.source_path.clone(),
            );
            let listed = spans
                .get(&key)
                .ok_or_else(|| StockFileSpansError::SpanMissing {
                    path: file.source_path.clone(),
                })?;
            if listed.sha256 != file.source_sha256 {
                return Err(StockFileSpansError::Sha256Differs {
                    path: file.source_path.clone(),
                    listed: file.source_sha256,
                    spanned: listed.sha256,
                });
            }
            *stock_span = Some(listed.span);
            let _first_file_of_span = attached.insert(key);
        }
        match spans.into_keys().find(|key| !attached.contains(key)) {
            None => Ok(()),
            Some((_, path)) => Err(StockFileSpansError::SpanOfUnlistedFile { path }),
        }
    }
}

fn spans_by_file(
    archives: Vec<SpannedArchive>,
) -> Result<BTreeMap<SpannedFileKey, ListedSpan>, StockFileSpansError> {
    let mut spans = BTreeMap::new();
    for archive in archives {
        for file in archive.files {
            let span = StockSpan::new(file.inode, file.start, file.end).map_err(|source| {
                StockFileSpansError::SpanEndsBeforeStart {
                    path: file.path.clone(),
                    source,
                }
            })?;
            match spans.entry((archive.parts.clone(), file.path)) {
                Entry::Vacant(entry) => {
                    let _first_span_of_file = entry.insert(ListedSpan {
                        sha256: file.sha256,
                        span,
                    });
                }
                Entry::Occupied(entry) => {
                    return Err(StockFileSpansError::DuplicateSpan {
                        path: entry.key().1.clone(),
                    });
                }
            }
        }
    }
    Ok(spans)
}

#[derive(Debug)]
pub(crate) enum StockFileSpansError {
    Json(serde_json::Error),
    DuplicateSpan {
        path: RepositoryPath,
    },
    SpanEndsBeforeStart {
        path: RepositoryPath,
        source: SpanEndsBeforeStart,
    },
    SpanMissing {
        path: RepositoryPath,
    },
    Sha256Differs {
        path: RepositoryPath,
        listed: Sha256Digest,
        spanned: Sha256Digest,
    },
    SpanOfUnlistedFile {
        path: RepositoryPath,
    },
}

impl StockFileSpansError {
    pub(crate) fn next_step(&self) -> &'static str {
        match self {
            Self::SpanMissing { .. }
            | Self::Sha256Differs { .. }
            | Self::SpanOfUnlistedFile { .. } => {
                "Write stock-file-spans.json again with fetch-public-sources locate from the \
                 unfree-files.json of this build, then build again."
            }
            Self::Json(_) | Self::DuplicateSpan { .. } | Self::SpanEndsBeforeStart { .. } => {
                "This is a defect of fetch-public-sources locate, which wrote the file. Report it \
                 with this message."
            }
        }
    }
}

impl fmt::Display for StockFileSpansError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(source) => write!(f, "it is not a list of stock file spans: {source}"),
            Self::DuplicateSpan { path } => {
                write!(f, "it lists {path} twice in one image archive")
            }
            Self::SpanEndsBeforeStart { path, source } => write!(f, "{path}: {source}"),
            Self::SpanMissing { path } => write!(
                f,
                "it lists no span for {path}, which unfree-files.json lists as a stock file of \
                 an image archive"
            ),
            Self::Sha256Differs {
                path,
                listed,
                spanned,
            } => write!(
                f,
                "it lists the SHA-256 {spanned} for {path}, and unfree-files.json lists {listed}"
            ),
            Self::SpanOfUnlistedFile { path } => write!(
                f,
                "it lists a span for {path}, which unfree-files.json lists as no stock file of \
                 an image archive with those parts"
            ),
        }
    }
}

impl Error for StockFileSpansError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Json(source) => Some(source),
            Self::SpanEndsBeforeStart { source, .. } => Some(source),
            Self::DuplicateSpan { .. }
            | Self::SpanMissing { .. }
            | Self::Sha256Differs { .. }
            | Self::SpanOfUnlistedFile { .. } => None,
        }
    }
}
