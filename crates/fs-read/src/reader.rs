// SPDX-License-Identifier: GPL-3.0-or-later

use std::cell::RefCell;
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::rc::Rc;

use byte_io::{ByteSource, SourceError};
use ext4_view::Ext4Read;
use lamfold::{BlockSource, FoldError};

use crate::error::FsReadError;

#[derive(Debug)]
struct ReadFailed;

impl Display for ReadFailed {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("the image could not be read")
    }
}

impl Error for ReadFailed {}

#[derive(Clone, Default)]
pub(crate) struct ReadFailure(Rc<RefCell<Option<SourceError>>>);

impl ReadFailure {
    fn record(&self, failure: SourceError) {
        *self.0.borrow_mut() = Some(failure);
    }

    fn take_for(&self, error: &impl LibraryError) -> Option<SourceError> {
        error
            .is_read_failure()
            .then(|| self.0.borrow_mut().take())
            .flatten()
    }

    pub(crate) fn walk_error<E: LibraryError>(
        &self,
        error: E,
        otherwise: impl FnOnce(E) -> FsReadError,
    ) -> FsReadError {
        self.take_for(&error)
            .map_or_else(|| otherwise(error), FsReadError::ReadImage)
    }

    pub(crate) fn body_error<E: LibraryError + Error + Send + Sync + 'static>(
        &self,
        error: E,
    ) -> SourceError {
        self.take_for(&error)
            .unwrap_or_else(|| SourceError::structure(error))
    }
}

pub(crate) trait LibraryError {
    fn is_read_failure(&self) -> bool;
}

impl LibraryError for ext4_view::Ext4Error {
    fn is_read_failure(&self) -> bool {
        self.as_io().is_some()
    }
}

impl LibraryError for FoldError {
    fn is_read_failure(&self) -> bool {
        matches!(self, FoldError::Io(_))
    }
}

#[derive(Clone)]
pub(crate) struct SourceReader {
    source: Rc<dyn ByteSource>,
    failure: ReadFailure,
}

impl SourceReader {
    pub(crate) fn new(source: Rc<dyn ByteSource>) -> Self {
        Self {
            source,
            failure: ReadFailure::default(),
        }
    }

    pub(crate) fn failure(&self) -> ReadFailure {
        self.failure.clone()
    }

    fn fill(&self, offset: u64, buf: &mut [u8]) -> Result<(), ReadFailed> {
        self.source.read_at(offset, buf).map_err(|failure| {
            self.failure.record(failure);
            ReadFailed
        })
    }
}

impl Ext4Read for SourceReader {
    fn read(
        &mut self,
        start_byte: u64,
        dst: &mut [u8],
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        self.fill(start_byte, dst).map_err(Into::into)
    }
}

impl BlockSource for SourceReader {
    fn len(&self) -> u64 {
        self.source.len()
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), FoldError> {
        self.fill(offset, buf)
            .map_err(|ReadFailed| FoldError::Io("the image could not be read"))
    }
}
