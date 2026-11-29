// SPDX-License-Identifier: GPL-3.0-only

mod decode;
mod index;
mod reader;
mod stored;

pub use decode::PclusterAlgorithm;
pub(crate) use reader::CompressedReader;
pub(crate) use stored::{first_stored_run, index_range, pcluster_ranges, stored_runs};

use crate::image_bytes::ImageBytes;

#[derive(Clone, Copy)]
pub(crate) enum IndexLayout {
    Full,
    Compact,
}

pub(crate) struct CompressedFile {
    pub(crate) image: ImageBytes,
    pub(crate) block_size: usize,
    pub(crate) lz4_zero_padding: bool,
    pub(crate) index: IndexLayout,
    pub(crate) header_at: u64,
}
