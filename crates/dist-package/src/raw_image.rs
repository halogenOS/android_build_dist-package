// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-or-later

use std::path::PathBuf;
use std::rc::Rc;

use byte_io::{ByteSource, SourceBody, SourceError};

use crate::error::CommandError;
use crate::files::open_file;

pub(crate) struct RawImage {
    path: PathBuf,
    pub source: Rc<dyn ByteSource>,
}

impl RawImage {
    pub(crate) fn open(path: PathBuf) -> Result<Self, CommandError> {
        match sparse_image::raw_image(Rc::new(open_file(&path)?)) {
            Ok(source) => Ok(Self { path, source }),
            Err(source) => Err(CommandError::SparseImage { path, source }),
        }
    }

    pub(crate) fn body(&self) -> SourceBody {
        SourceBody::new(Rc::clone(&self.source))
    }

    pub(crate) fn read_error(&self, source: SourceError) -> CommandError {
        CommandError::ReadImage {
            path: self.path.clone(),
            source,
        }
    }
}
