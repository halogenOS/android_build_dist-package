// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use std::rc::Rc;

use byte_file::sibling_path;
use byte_io::{
    Body, ByteSource, CopyError, READ_PIECE_LEN, Scratch, SourceBody, to_len, visit_pieces,
};
use release::{PartitionName, ReleaseFile, WrittenImage};
use sha256::{RunningDigest, Sha256Digest};
use sparse_image::{SparseWriteError, write_sparse_image};

use crate::error::CommandError;
use crate::files::{create_file, open_file, write_file};
use crate::raw_image::RawImage;

const PARTIAL_SUFFIX: &str = ".partial";

pub(crate) struct DistFolder {
    folder: PathBuf,
    target: PathBuf,
}

impl DistFolder {
    pub(crate) fn create(target: &Path) -> Result<Self, CommandError> {
        let folder =
            sibling_path(target, PARTIAL_SUFFIX).map_err(|source| CommandError::Write {
                path: target.to_owned(),
                source,
            })?;
        let make_empty = || {
            remove_if_present(&folder)?;
            fs::create_dir_all(&folder)
        };
        make_empty().map_err(|source| CommandError::Write {
            path: folder.clone(),
            source,
        })?;
        Ok(Self {
            folder,
            target: target.to_owned(),
        })
    }

    pub(crate) fn publish(self) -> Result<PathBuf, CommandError> {
        let replace = || {
            remove_if_present(&self.target)?;
            fs::rename(&self.folder, &self.target)
        };
        replace().map_err(|source| CommandError::Write {
            path: self.target.clone(),
            source,
        })?;
        Ok(self.target.clone())
    }

    pub(crate) fn write(&self, file: ReleaseFile<'_>, bytes: &[u8]) -> Result<(), CommandError> {
        write_file(&self.file_path(file), bytes)
    }

    pub(crate) fn write_payload_metadata(
        &self,
        bytes: &[u8],
    ) -> Result<WrittenImage, CommandError> {
        self.write(ReleaseFile::PayloadMetadata, bytes)?;
        Ok(WrittenImage {
            sha256: Sha256Digest::of(bytes),
            size: to_len(bytes.len()),
        })
    }

    pub(crate) fn write_image(
        &self,
        file: ReleaseFile<'_>,
        image: &RawImage,
    ) -> Result<WrittenImage, CommandError> {
        let path = self.file_path(file);
        let mut digest = RunningDigest::default();
        let mut write = || {
            let mut out = create_file(&path).map_err(CopyError::Sink)?;
            let size = visit_pieces(&image.body(), &mut Scratch::new(READ_PIECE_LEN), |piece| {
                digest.update(piece);
                out.write_all(piece).map_err(CopyError::Sink)
            })?;
            out.commit().map_err(CopyError::Sink)?;
            Ok(size)
        };
        let size = write().map_err(|error| match error {
            CopyError::Source(source) => image.read_error(source),
            CopyError::Sink(source) => CommandError::Write {
                path: path.clone(),
                source,
            },
        })?;
        Ok(WrittenImage {
            sha256: digest.finish(),
            size,
        })
    }

    pub(crate) fn write_free_bytes(
        &self,
        partition: &PartitionName,
        free_bytes: &dyn ByteSource,
    ) -> Result<WrittenImage, CommandError> {
        let path = self.file_path(ReleaseFile::FreeBytes(partition));
        let write_error = |source| CommandError::Write {
            path: path.clone(),
            source,
        };
        let mut out = create_file(&path).map_err(write_error)?;
        write_sparse_image(free_bytes, &mut out).map_err(|source| match source {
            SparseWriteError::Write(source) => write_error(source),
            source => CommandError::FreeBytes {
                partition: partition.clone(),
                source,
            },
        })?;
        out.commit().map_err(write_error)?;
        let written = SourceBody::new(Rc::new(open_file(&path)?));
        let sha256 = Sha256Digest::of_body(&written, &mut Scratch::new(READ_PIECE_LEN)).map_err(
            |source| CommandError::ReadImage {
                path: path.clone(),
                source,
            },
        )?;
        Ok(WrittenImage {
            sha256,
            size: written.len(),
        })
    }

    pub(crate) fn file_path(&self, file: ReleaseFile<'_>) -> PathBuf {
        file.path_in(&self.folder)
    }
}

impl Drop for DistFolder {
    fn drop(&mut self) {
        let _left_for_next_run: io::Result<()> = remove_if_present(&self.folder);
    }
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_dir_all(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        removed => removed,
    }
}
