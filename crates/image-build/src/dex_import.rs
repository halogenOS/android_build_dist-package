// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-or-later

use std::error::Error;
use std::fmt;
use std::rc::Rc;

use byte_io::{Body, SourceError, VecBody, read_all};
use dex_import::{DexImportError, installed_dex_import_jar};

#[derive(Debug)]
pub enum DexImportJarError {
    Read(SourceError),
    Copy(DexImportError),
}

impl fmt::Display for DexImportJarError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(source) => write!(f, "the jar of the source cannot be read: {source}"),
            Self::Copy(source) => write!(f, "the jar of the source cannot be installed: {source}"),
        }
    }
}

impl Error for DexImportJarError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Read(source) => Some(source),
            Self::Copy(source) => Some(source),
        }
    }
}

pub(crate) fn installed_jar(jar: &dyn Body) -> Result<Rc<dyn Body>, DexImportJarError> {
    let bytes = read_all(jar).map_err(DexImportJarError::Read)?;
    let installed = installed_dex_import_jar(&bytes).map_err(DexImportJarError::Copy)?;
    Ok(Rc::new(VecBody::new(installed)))
}
