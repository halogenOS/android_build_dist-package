// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs;
use std::io::{self, Write};
use std::path::Path;

use byte_file::{FileSource, PartialFile};

use crate::error::CommandError;

pub(crate) fn open_file(path: &Path) -> Result<FileSource, CommandError> {
    FileSource::open(path).map_err(|source| read_error(path, source))
}

pub(crate) fn read_bytes(path: &Path) -> Result<Vec<u8>, CommandError> {
    fs::read(path).map_err(|source| read_error(path, source))
}

pub(crate) fn read_text(path: &Path) -> Result<String, CommandError> {
    fs::read_to_string(path).map_err(|source| read_error(path, source))
}

pub(crate) fn write_file(path: &Path, bytes: &[u8]) -> Result<(), CommandError> {
    let write = || {
        let mut file = create_file(path)?;
        file.write_all(bytes)?;
        file.commit()
    };
    write().map_err(|source| CommandError::Write {
        path: path.to_owned(),
        source,
    })
}

pub(crate) fn create_file(path: &Path) -> io::Result<PartialFile> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    PartialFile::create(path)
}

fn read_error(path: &Path, source: io::Error) -> CommandError {
    CommandError::Read {
        path: path.to_owned(),
        source,
    }
}
