// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

#![forbid(unsafe_code)]

mod app_import;
mod content;
mod content_window;
mod delta;
mod dex_import;
mod erofs_queue;
mod error;
mod masked;
mod places;
mod signed;
mod stock;
mod writer;

use std::io::Write;
use std::rc::Rc;

use byte_io::{Body, ByteSource};
use release::{Content, Delta, ImagePath, WrittenImage};
use sha256::Sha256Digest;

use crate::content::unfree_content;
use crate::delta::{EditPieces, EditToApply};
use crate::places::find_places;
use crate::writer::ImageWriter;

pub use crate::app_import::AppImportApkError;
pub use crate::delta::DeltaError;
pub use crate::dex_import::DexImportJarError;
pub use crate::error::ImageBuildError;
pub use crate::masked::{MaskedImage, mask_unfree_data};
pub use crate::signed::{SignatureCutError, SignatureError};
pub use crate::stock::StockFixupError;

pub struct FileToFill<'a> {
    path: &'a ImagePath,
    content: &'a Content,
    fetched: Rc<dyn ByteSource>,
    edit: Option<EditToApply<'a>>,
}

impl<'a> FileToFill<'a> {
    /// A file of the image, with the bytes of `fetched` and the edit in `content`.
    /// `open_delta_file` opens the delta file of an edit by its SHA-256.
    ///
    /// # Errors
    ///
    /// Returns the error of `open_delta_file`.
    pub fn new<E>(
        path: &'a ImagePath,
        content: &'a Content,
        fetched: Rc<dyn ByteSource>,
        open_delta_file: impl FnOnce(&'a Sha256Digest) -> Result<Rc<dyn Body>, E>,
    ) -> Result<Self, E> {
        let edit = content
            .edit()
            .map(|edit| {
                let pieces = match &edit.delta {
                    Delta::Inline { pieces } => EditPieces::Inline(pieces),
                    Delta::File { sha256, .. } => EditPieces::File(open_delta_file(sha256)?),
                };
                Ok(EditToApply { edit, pieces })
            })
            .transpose()?;
        Ok(Self {
            path,
            content,
            fetched,
            edit,
        })
    }

    #[must_use]
    pub fn from_our_copy(
        path: &'a ImagePath,
        content: &'a Content,
        ours: Rc<dyn ByteSource>,
    ) -> Self {
        Self {
            path,
            content,
            fetched: ours,
            edit: None,
        }
    }
}

/// Writes the raw image built from `free_bytes` with the bytes of `files` filled in to `out`, and
/// reports the progress to `on_progress`.
///
/// # Errors
///
/// Fails when the sparse headers or the filesystem of `free_bytes` cannot be read, when the image
/// stores a file of `files` in another way than its content expects, when `build_image` cannot
/// build the bytes of a file, or when `out` fails. `out` may then contain part of the image.
pub fn build_image(
    free_bytes: Rc<dyn ByteSource>,
    files: &[FileToFill<'_>],
    out: &mut dyn Write,
    on_progress: &mut dyn FnMut(u64),
) -> Result<WrittenImage, ImageBuildError> {
    let image = sparse_image::raw_image(free_bytes).map_err(ImageBuildError::SparseHeaders)?;
    let places = find_places(&image, files)?;
    let contents = files
        .iter()
        .map(unfree_content)
        .collect::<Result<Vec<_>, _>>()?;
    let mut writer = ImageWriter::new(&*image, out, on_progress);
    writer.write_places(files, &contents, &places)?;
    writer.finish()
}
