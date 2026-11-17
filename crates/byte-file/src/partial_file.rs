// SPDX-License-Identifier: GPL-3.0-or-later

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

    pub fn commit(mut self) -> io::Result<()> {
        self.writer.flush()?;
        self.writer.get_ref().sync_all()?;
        fs::rename(&self.partial, &self.target)?;
        self.finished = true;
        Ok(())
    }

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
