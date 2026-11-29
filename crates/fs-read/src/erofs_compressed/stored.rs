// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::ops::Range;

use byte_io::to_len;

use super::CompressedFile;
use super::decode::{Coding, PclusterAlgorithm};
use super::index::{Extent, Extents, index_end};
use crate::error::{Corruption, FsReadError, UnsupportedLayout};
use crate::{Lz4Padding, RunCoding, StoredRun};

pub(crate) fn stored_runs(file: &CompressedFile, size: u64) -> Result<Vec<StoredRun>, FsReadError> {
    let mut extents = Extents::open(file, size)?;
    let mut runs = Vec::new();
    while let Some((extent, len)) = extents.next_with_len()? {
        if len > 0 {
            runs.push(stored_run(file, &extent, len)?);
        }
    }
    if runs.is_empty() && size > 0 {
        return Err(file.image.corrupt(Corruption::PclustersEndBeforeFileSize));
    }
    Ok(runs)
}

pub(crate) fn pcluster_ranges(
    file: &CompressedFile,
    size: u64,
) -> Result<Vec<Range<u64>>, FsReadError> {
    let mut extents = Extents::open(file, size)?;
    let mut ranges = Vec::new();
    while let Some((extent, len)) = extents.next_with_len()? {
        if len > 0 {
            let start = pcluster_at(file, &extent)?;
            ranges.push(start..file.image.add(start, pcluster_len(file, &extent)?)?);
        }
    }
    Ok(ranges)
}

/// The bytes of the image from the map header of the file to the end of its index.
pub(crate) fn index_range(file: &CompressedFile, size: u64) -> Result<Range<u64>, FsReadError> {
    Ok(file.header_at..index_end(file, size)?)
}

/// The first run of the file that stores bytes, without reading the index past it.
pub(crate) fn first_stored_run(
    file: &CompressedFile,
    size: u64,
) -> Result<Option<StoredRun>, FsReadError> {
    let mut extents = Extents::open(file, size)?;
    while let Some((extent, len)) = extents.next_with_len()? {
        if len > 0 {
            return stored_run(file, &extent, len).map(Some);
        }
    }
    Ok(None)
}

/// The run of `extent`, which decodes to `len` bytes of the file.
fn stored_run(file: &CompressedFile, extent: &Extent, len: u64) -> Result<StoredRun, FsReadError> {
    let image_offset = pcluster_at(file, extent)?;
    let stored_len = pcluster_len(file, extent)?;
    let coding = match extent.coding {
        Coding::Plain if len <= stored_len => RunCoding::Plain,
        Coding::Plain => return Err(file.image.corrupt(Corruption::PclusterDoesNotDecode)),
        Coding::Compressed(PclusterAlgorithm::Lz4) if extent.blocks == 1 => RunCoding::Lz4 {
            stored_len: file.block_size,
            padding: if file.lz4_zero_padding {
                Lz4Padding::ZerosBefore
            } else {
                Lz4Padding::ZerosAfter
            },
        },
        Coding::Compressed(PclusterAlgorithm::Lz4) => {
            return Err(file
                .image
                .unsupported(UnsupportedLayout::MultiBlockPcluster {
                    blocks: extent.blocks,
                }));
        }
        Coding::Compressed(algorithm) => {
            return Err(file
                .image
                .unsupported(UnsupportedLayout::PclusterAlgorithm { algorithm }));
        }
    };
    Ok(StoredRun {
        file_offset: extent.start,
        len,
        image_offset,
        coding,
    })
}

fn pcluster_len(file: &CompressedFile, extent: &Extent) -> Result<u64, FsReadError> {
    u64::from(extent.blocks)
        .checked_mul(to_len(file.block_size))
        .ok_or_else(|| file.image.corrupt(Corruption::OffsetOverflows))
}

fn pcluster_at(file: &CompressedFile, extent: &Extent) -> Result<u64, FsReadError> {
    file.image
        .locate(0, u64::from(extent.blkaddr), file.block_size)
}
