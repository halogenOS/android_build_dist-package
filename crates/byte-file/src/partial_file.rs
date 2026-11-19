// SPDX-License-Identifier: GPL-3.0-only

use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};

use crate::sibling_path::sibling_path;

const PARTIAL_SUFFIX: &str = ".partial";

#[derive(Debug)]
pub struct PartialFile {
    target: PathBuf,
    partial: PathBuf,
    writer: BufWriter<File>,
    finished: bool,
}

impl PartialFile {
    /// Creates a file next to `target` that `commit` moves to `target`.
    ///
    /// # Errors
    ///
    /// Fails when `target` does not have a file name, when something other than a regular file
    /// is at `target`, or when the partial file cannot be created.
    pub fn create(target: &Path) -> io::Result<Self> {
        let partial = sibling_path(target, PARTIAL_SUFFIX)?;
        ensure_regular_or_absent(target)?;
        let writer = BufWriter::new(File::create(&partial)?);
        Ok(Self {
            target: target.to_owned(),
            partial,
            writer,
            finished: false,
        })
    }

    /// Writes the buffered bytes to disk and moves the file to its target.
    ///
    /// # Errors
    ///
    /// Fails when the bytes cannot be written or synced, or when the file cannot be renamed to its
    /// target. `commit` then removes the partial file.
    pub fn commit(mut self) -> io::Result<()> {
        self.writer.flush()?;
        self.writer.get_ref().sync_all()?;
        fs::rename(&self.partial, &self.target)?;
        self.finished = true;
        Ok(())
    }

    /// Removes the partial file and leaves the target as it is.
    ///
    /// # Errors
    ///
    /// Fails when the partial file exists and cannot be removed.
    pub fn discard(mut self) -> io::Result<()> {
        self.finished = true;
        remove_partial(&self.partial)
    }
}

impl Write for PartialFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.writer.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

impl Drop for PartialFile {
    fn drop(&mut self) {
        if !self.finished {
            let _unreportable_in_drop = remove_partial(&self.partial);
        }
    }
}

fn ensure_regular_or_absent(target: &Path) -> io::Result<()> {
    match fs::metadata(target) {
        Ok(metadata) if !metadata.is_file() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the output path is not a regular file",
        )),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn remove_partial(partial: &Path) -> io::Result<()> {
    match fs::remove_file(partial) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}
