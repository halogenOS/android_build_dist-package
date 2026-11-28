// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

//! Android sparse images, as `system/core/libsparse/sparse_format.h` defines them: reading their
//! chunks, writing a raw image as one, and splitting one into parts no longer than a given length.

#![forbid(unsafe_code)]

mod error;
mod format;
mod raw_image;
mod sparse_file;
mod split;
mod write;

pub use error::SparseImageError;
pub use format::{ChunkHeader, ChunkType, FileHeader, SparseLayout};
pub use raw_image::raw_image;
pub use sparse_file::{SparseChunk, SparseFile, read_sparse_file};
pub use split::{ImageBlocks, SparseFilePart, min_split_len};
pub use write::{BLOCK_LEN, SparseWriteError, write_sparse_image};
