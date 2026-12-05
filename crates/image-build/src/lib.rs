// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

//! The build of a partition image from its free bytes and the files fetched for it by a release,
//! or the files as the image installs them, byte for byte as the build of the ROM made it.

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

use std::collections::BTreeMap;
use std::io::Write;
use std::rc::Rc;

use byte_io::{Body, ByteSource, SourceBody};
use release::{BuiltImage, Content, Delta, ImagePath, WrittenImage};
use sha256::Sha256Digest;

use crate::content::unfree_content;
use crate::delta::{EditPieces, EditToApply};
use crate::places::find_places;
use crate::writer::ImageWriter;

pub use crate::app_import::AppImportApkError;
pub use crate::delta::DeltaError;
pub use crate::dex_import::DexImportJarError;
pub use crate::error::{ImageBuildError, StoredImageBuildError};
pub use crate::masked::{MaskedImage, mask_unfree_data};
pub use crate::signed::{SignatureCutError, SignatureError};
pub use crate::stock::StockFixupError;

/// A file of the image whose bytes the build fills in: made from the bytes fetched for it, or
/// installed as they are.
pub struct FileToFill<'a> {
    path: &'a ImagePath,
    content: &'a Content,
    bytes: FileBytes<'a>,
}

/// Where the build takes the bytes of a file of the image from.
enum FileBytes<'a> {
    /// The file is made from `fetched` with `edit`, then the fixups and the change of its content.
    Made {
        fetched: Rc<dyn ByteSource>,
        edit: Option<EditToApply<'a>>,
    },
    /// The file as it is installed in the image.
    Installed(Rc<dyn ByteSource>),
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
            bytes: FileBytes::Made { fetched, edit },
        })
    }

    /// A file of the image whose bytes are `ours`, the file as the build made it, without an edit.
    #[must_use]
    pub fn from_our_copy(
        path: &'a ImagePath,
        content: &'a Content,
        ours: Rc<dyn ByteSource>,
    ) -> Self {
        Self {
            path,
            content,
            bytes: FileBytes::Made {
                fetched: ours,
                edit: None,
            },
        }
    }

    /// A file of the image whose bytes are `installed`, the file as the image stores it, with the
    /// SHA-256 and the size of `content`. The build takes them as they are, without the edit, the
    /// fixups or the change of `content`.
    #[must_use]
    pub fn installed(
        path: &'a ImagePath,
        content: &'a Content,
        installed: Rc<dyn ByteSource>,
    ) -> Self {
        Self {
            path,
            content,
            bytes: FileBytes::Installed(installed),
        }
    }

    /// The length of the installed bytes of the file, where the build takes them as they are.
    fn installed_len(&self) -> Option<u64> {
        match &self.bytes {
            FileBytes::Installed(installed) => Some(installed.len()),
            FileBytes::Made { .. } => None,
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
    build_image_from(0, free_bytes, files, out, on_progress)
}

/// Writes the bytes of the image of [`build_image`] from the byte at `start` on, and reports the
/// offset in the image up to which it is made to `on_progress`. The result is the SHA-256 and the
/// size of the bytes written to `out`.
///
/// # Errors
///
/// Fails as [`build_image`].
pub fn build_image_from(
    start: u64,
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
    let mut writer = ImageWriter::new(&*image, start, out, on_progress);
    writer.write_places(files, &contents, &places)?;
    writer.finish()
}

/// Writes `image` from the byte at `start` on, as [`build_image_from`] does, from `files`, the
/// files stored by their SHA-256. An unfree file of `image` is its installed file where `files`
/// holds a file under the SHA-256 of its content, and otherwise is made from the fetched file and
/// the delta file of [`BuiltImage::fetched_files`].
///
/// # Errors
///
/// Fails when `files` misses a file of the image, and otherwise as [`build_image`].
pub fn build_stored_image(
    start: u64,
    image: &BuiltImage,
    files: &BTreeMap<Sha256Digest, Rc<dyn ByteSource>>,
    out: &mut dyn Write,
    on_progress: &mut dyn FnMut(u64),
) -> Result<WrittenImage, StoredImageBuildError> {
    let stored_file = |sha256: &Sha256Digest| {
        files
            .get(sha256)
            .map(Rc::clone)
            .ok_or(StoredImageBuildError::FileMissing { sha256: *sha256 })
    };
    let files_to_fill = image
        .unfree_files
        .iter()
        .map(|(path, content)| match files.get(&content.sha256()) {
            Some(installed) => Ok(FileToFill::installed(path, content, Rc::clone(installed))),
            None => FileToFill::new(
                path,
                content,
                stored_file(&content.fetched_file().sha256)?,
                |sha256| {
                    stored_file(sha256)
                        .map(|file| -> Rc<dyn Body> { Rc::new(SourceBody::new(file)) })
                },
            ),
        })
        .collect::<Result<Vec<_>, _>>()?;
    build_image_from(
        start,
        stored_file(&image.free_bytes.sha256)?,
        &files_to_fill,
        out,
        on_progress,
    )
    .map_err(StoredImageBuildError::Build)
}
