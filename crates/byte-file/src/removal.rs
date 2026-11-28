// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::fs;
use std::io;
use std::path::Path;

/// Removes the file at `path`. A path with nothing at it counts as removed.
///
/// # Errors
///
/// Fails when the file cannot be removed.
pub fn remove_if_present(path: &Path) -> io::Result<()> {
    count_absent_as_removed(fs::remove_file(path))
}

/// Removes the folder at `path` with everything in it. A path with nothing at it counts as
/// removed.
///
/// # Errors
///
/// Fails when the folder or a file in it cannot be removed.
pub fn remove_folder_if_present(path: &Path) -> io::Result<()> {
    count_absent_as_removed(fs::remove_dir_all(path))
}

fn count_absent_as_removed(removed: io::Result<()>) -> io::Result<()> {
    match removed {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        removed => removed,
    }
}
