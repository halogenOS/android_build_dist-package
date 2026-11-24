// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use byte_io::to_len;

use super::CompressedFile;
use super::decode::{Coding, PclusterAlgorithm};
use super::index::{Extent, Extents};
use crate::error::{Corruption, FsReadError, UnsupportedLayout};
use crate::{Lz4Padding, RunCoding, StoredRun};

pub(crate) fn stored_runs(file: &CompressedFile, size: u64) -> Result<Vec<StoredRun>, FsReadError> {
    let mut extents = Extents::open(file, size)?;
    let mut runs = Vec::new();
    while let Some((extent, len)) = extents.next_with_len()? {
        if len == 0 {
            continue;
        }
        let image_offset = pcluster_at(file, &extent)?;
        let stored_len = u64::from(extent.blocks)
            .checked_mul(to_len(file.block_size))
            .ok_or_else(|| file.image.corrupt(Corruption::OffsetOverflows))?;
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
        runs.push(StoredRun {
            file_offset: extent.start,
            len,
            image_offset,
            coding,
        });
    }
    if runs.is_empty() && size > 0 {
        return Err(file.image.corrupt(Corruption::PclustersEndBeforeFileSize));
    }
    Ok(runs)
}

pub(crate) fn first_pcluster_at(
    file: &CompressedFile,
    size: u64,
) -> Result<Option<u64>, FsReadError> {
    let mut extents = Extents::open(file, size)?;
    while let Some((extent, len)) = extents.next_with_len()? {
        if len > 0 {
            return pcluster_at(file, &extent).map(Some);
        }
    }
    Ok(None)
}

fn pcluster_at(file: &CompressedFile, extent: &Extent) -> Result<u64, FsReadError> {
    file.image
        .locate(0, u64::from(extent.blkaddr), file.block_size)
}
