// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::io::Write;
use std::num::NonZeroUsize;
use std::ops::Range;
use std::rc::Rc;

use byte_io::{ByteSource, CopyError, Scratch, SourceError, visit_pieces};
use fs_read::{DataStart, ImageFile, ImageFiles};
use sha256::{RunningDigest, Sha256Digest};

use crate::{CopyFileError, PackageError};

/// A regular file of the image of a partition, found by its path.
pub struct PartitionFile {
    path: String,
    file: ImageFile,
}

/// The image of a partition opened to find and copy its files.
pub struct PartitionFiles {
    partition: String,
    files: ImageFiles,
    scratch: Scratch,
}

impl PartitionFiles {
    /// Opens the filesystem in `image`, the image of the partition `partition`. Files are read
    /// through a buffer of `piece_len` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`PackageError::Filesystem`] when the filesystem of `image` cannot be read.
    pub fn open(
        partition: &str,
        image: Rc<dyn ByteSource>,
        piece_len: NonZeroUsize,
    ) -> Result<Self, PackageError> {
        let files = ImageFiles::open(image).map_err(|source| PackageError::Filesystem {
            partition: partition.to_owned(),
            source,
        })?;
        Ok(Self {
            partition: partition.to_owned(),
            files,
            scratch: Scratch::new(piece_len),
        })
    }

    /// Writes the file `path` to `sink` and returns the number of bytes written.
    ///
    /// # Errors
    ///
    /// Returns the error of [`Self::find_file`] for `path`, and otherwise the error of
    /// [`Self::copy_found_file`].
    pub fn copy_file(
        &mut self,
        path: &str,
        sha256: Sha256Digest,
        sink: &mut dyn Write,
    ) -> Result<u64, CopyFileError> {
        let file = self.find_file(path)?;
        self.copy_found_file(&file, sha256, sink)
    }

    /// The file `path`, found without reading its bytes.
    ///
    /// # Errors
    ///
    /// Returns [`PackageError::Filesystem`] when the function cannot search the filesystem for
    /// `path`, and [`PackageError::FileMissing`] when it does not find a file `path`.
    pub fn find_file(&self, path: &str) -> Result<PartitionFile, PackageError> {
        let file = self
            .files
            .file(path)
            .map_err(|source| PackageError::Filesystem {
                partition: self.partition.clone(),
                source,
            })?
            .ok_or_else(|| self.file_missing(path))?;
        Ok(PartitionFile {
            path: path.to_owned(),
            file,
        })
    }

    /// Where the image stores the first bytes of `file`, `None` when it does not store any.
    ///
    /// # Errors
    ///
    /// Returns [`PackageError::Filesystem`] when the layout of `file` cannot be read.
    pub fn data_start(&self, file: &PartitionFile) -> Result<Option<DataStart>, PackageError> {
        file.file
            .data_start()
            .map_err(|source| PackageError::Filesystem {
                partition: self.partition.clone(),
                source,
            })
    }

    pub(crate) fn image_ranges(
        &self,
        file: &PartitionFile,
    ) -> Result<Vec<Range<u64>>, PackageError> {
        file.file
            .data_ranges()
            .map_err(|source| PackageError::Filesystem {
                partition: self.partition.clone(),
                source,
            })
    }

    /// Writes `file` to `sink` and returns the number of bytes written.
    ///
    /// # Errors
    ///
    /// Returns [`CopyFileError::Package`] when the function cannot read the file or computes a
    /// SHA-256 other than `sha256` for it. Returns [`CopyFileError::Sink`] when `sink` fails. On any
    /// error, `sink` may already contain part or all of the file.
    pub fn copy_found_file(
        &mut self,
        file: &PartitionFile,
        sha256: Sha256Digest,
        sink: &mut dyn Write,
    ) -> Result<u64, CopyFileError> {
        let path = file.path.as_str();
        let mut digest = RunningDigest::default();
        let len = visit_pieces(&*file.file.body, &mut self.scratch, |piece| {
            digest.update(piece);
            sink.write_all(piece).map_err(CopyError::Sink)
        })
        .map_err(|error| match error {
            CopyError::Source(source) => self.read_failure(path, source).into(),
            CopyError::Sink(source) => CopyFileError::Sink(source),
        })?;
        self.check_digest(path, sha256, digest.finish())?;
        Ok(len)
    }

    fn check_digest(
        &self,
        path: &str,
        expected: Sha256Digest,
        found: Sha256Digest,
    ) -> Result<(), PackageError> {
        if found != expected {
            return Err(PackageError::FileMismatch {
                partition: self.partition.clone(),
                path: path.to_owned(),
                expected,
                found,
            });
        }
        Ok(())
    }

    #[must_use]
    fn file_missing(&self, path: &str) -> PackageError {
        PackageError::FileMissing {
            partition: self.partition.clone(),
            path: path.to_owned(),
        }
    }

    #[must_use]
    fn read_failure(&self, path: &str, source: SourceError) -> PackageError {
        PackageError::FileRead {
            partition: self.partition.clone(),
            path: path.to_owned(),
            source,
        }
    }
}
