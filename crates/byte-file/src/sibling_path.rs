// SPDX-License-Identifier: GPL-3.0-only

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

/// `target` with `suffix` added to the end of its file name.
///
/// # Errors
///
/// Fails when `target` does not have a file name, such as `/` or a path that ends in `..`.
pub fn sibling_path(target: &Path, suffix: &str) -> io::Result<PathBuf> {
    let mut name = target
        .file_name()
        .map(OsString::from)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the path has no file name"))?;
    name.push(suffix);
    Ok(target.with_file_name(name))
}
