// SPDX-License-Identifier: GPL-3.0-only

use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, BufWriter, Write};
use std::os::unix::fs::{PermissionsExt, fchown};
use std::path::{Path, PathBuf};

use sha256::RunningDigest;

use crate::partial_path::partial_path;
use crate::removal::remove_if_present;

/// A file written under its partial path, which [`Self::commit`] moves to its target once it is
/// complete.
#[derive(Debug)]
pub struct PartialFile {
    target: PathBuf,
    partial: PathBuf,
    writer: BufWriter<File>,
    finished: bool,
    when_dropped: WhenDropped,
}

/// What a partial file that is dropped before it is finished does with its bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WhenDropped {
    Removed,
    Kept,
}

impl PartialFile {
    /// Creates a file next to `target` that `commit` moves to `target`.
    ///
    /// # Errors
    ///
    /// Fails when `target` does not have a file name, when something other than a regular file
    /// is at `target`, or when the partial file cannot be created.
    pub fn create(target: &Path) -> io::Result<Self> {
        let partial = partial_path(target)?;
        ensure_regular_or_absent(target)?;
        let writer = BufWriter::new(File::create(&partial)?);
        Ok(Self {
            target: target.to_owned(),
            partial,
            writer,
            finished: false,
            when_dropped: WhenDropped::Removed,
        })
    }

    /// Creates a file next to `target`, moved to `target` by `commit`, with the mode and group of
    /// `access` set before any byte is written, so that the file at `target` has them from the
    /// moment it appears.
    ///
    /// # Errors
    ///
    /// Fails as `create` does, and when the group or the mode cannot be set.
    pub fn create_with_access(target: &Path, access: FileAccess) -> io::Result<Self> {
        let created = Self::create(target)?;
        let file = created.writer.get_ref();
        fchown(file, None, Some(access.group))?;
        file.set_permissions(Permissions::from_mode(access.mode))?;
        Ok(created)
    }

    /// Opens the partial file left next to `target` by an earlier writer, to append to its
    /// bytes, and reads those bytes again for their length and running SHA-256. Without such a
    /// file it starts an empty one, as `create` does.
    ///
    /// # Errors
    ///
    /// Fails when `target` does not have a file name, when something other than a regular file
    /// is at `target`, or when the partial file cannot be opened or read.
    pub fn reopen(target: &Path) -> io::Result<(Self, StoredPrefix)> {
        let partial = partial_path(target)?;
        ensure_regular_or_absent(target)?;
        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(&partial)?;
        let stored = StoredPrefix::read(&mut file)?;
        Ok((
            Self {
                target: target.to_owned(),
                partial,
                writer: BufWriter::new(file),
                finished: false,
                when_dropped: WhenDropped::Removed,
            },
            stored,
        ))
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

    /// Writes the buffered bytes to the partial file and leaves it next to the target, for a later
    /// `reopen` to continue.
    ///
    /// # Errors
    ///
    /// Fails when the bytes cannot be written. The partial file then contains the bytes that
    /// were written to it.
    pub fn keep(mut self) -> io::Result<()> {
        self.finished = true;
        self.writer.flush()
    }

    /// The file, made to be left next to the target for a later `reopen` when it is dropped
    /// before it is finished, as `keep` leaves it, instead of being removed.
    #[must_use]
    pub fn kept_when_dropped(mut self) -> Self {
        self.when_dropped = WhenDropped::Kept;
        self
    }

    /// Removes the partial file and leaves the target as it is.
    ///
    /// # Errors
    ///
    /// Fails when the partial file exists and cannot be removed.
    pub fn discard(mut self) -> io::Result<()> {
        self.finished = true;
        remove_if_present(&self.partial)
    }
}

/// The mode and the group given to a file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileAccess {
    /// The permission bits of the file, as `chmod` takes them.
    pub mode: u32,
    /// The id of the group of the file.
    pub group: u32,
}

/// The bytes already in a reopened partial file: their length and their running SHA-256,
/// continued by the bytes appended next.
#[derive(Clone)]
pub struct StoredPrefix {
    /// The number of bytes in the file.
    pub len: u64,
    /// The SHA-256 of the bytes in the file, open for the bytes appended next.
    pub digest: RunningDigest,
}

impl StoredPrefix {
    fn read(file: &mut File) -> io::Result<Self> {
        let mut digest = RunningDigest::default();
        let len = io::copy(file, &mut digest)?;
        Ok(Self { len, digest })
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
        if self.finished {
            return;
        }
        let _unreportable_in_drop = match self.when_dropped {
            WhenDropped::Removed => remove_if_present(&self.partial),
            WhenDropped::Kept => self.writer.flush(),
        };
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
