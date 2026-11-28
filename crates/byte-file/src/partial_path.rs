// SPDX-License-Identifier: GPL-3.0-only

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

const PARTIAL_SUFFIX: &str = ".partial";

/// The path next to `target` where the file or folder for `target` is written until it is complete:
/// `target` with `.partial` added to the end of its file name.
///
/// # Errors
///
/// Fails when `target` does not have a file name, such as `/` or a path that ends in `..`.
pub fn partial_path(target: &Path) -> io::Result<PathBuf> {
    let mut name = target
        .file_name()
        .map(OsString::from)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the path has no file name"))?;
    name.push(PARTIAL_SUFFIX);
    Ok(target.with_file_name(name))
}
