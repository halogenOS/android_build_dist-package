// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::ops::Range;
use std::rc::Rc;

use byte_io::{ByteSource, SourceError, clamp_len, to_len};

use crate::places::find_places;
use crate::{FileToFill, ImageBuildError};

/// An image read with zeros in place of the stored bytes of its unfree files.
pub struct MaskedImage {
    image: Rc<dyn ByteSource>,
    unfree: Vec<Range<u64>>,
}

/// `image` with zeros in place of the stored bytes of `files`.
///
/// # Errors
///
/// Fails when the filesystem of `image` cannot be read, or when it does not store a file of `files`
/// as a regular file of the size of its content.
pub fn mask_unfree_data(
    image: Rc<dyn ByteSource>,
    files: &[FileToFill<'_>],
) -> Result<MaskedImage, ImageBuildError> {
    let unfree = find_places(&image, files)?
        .iter()
        .map(|place| place.run.image_range())
        .collect();
    Ok(MaskedImage { image, unfree })
}

impl MaskedImage {
    fn zero_unfree_data(&self, offset: u64, bytes: &mut [u8]) {
        let end = offset + to_len(bytes.len());
        let first = self.unfree.partition_point(|range| range.end <= offset);
        for range in self.unfree[first..]
            .iter()
            .take_while(|range| range.start < end)
        {
            let start = clamp_len(range.start.saturating_sub(offset), bytes.len());
            let stop = clamp_len(range.end - offset, bytes.len());
            bytes[start..stop].fill(0);
        }
    }
}

impl ByteSource for MaskedImage {
    fn len(&self) -> u64 {
        self.image.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), SourceError> {
        self.image.read_at(offset, buf)?;
        self.zero_unfree_data(offset, buf);
        Ok(())
    }

    fn read_up_to(&self, offset: u64, len: u64) -> Result<Vec<u8>, SourceError> {
        let mut bytes = self.image.read_up_to(offset, len)?;
        self.zero_unfree_data(offset, &mut bytes);
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use byte_io::MemorySource;

    use super::*;

    fn masked() -> MaskedImage {
        MaskedImage {
            image: Rc::new(MemorySource::new(vec![1; 100])),
            unfree: vec![10..20, 30..40],
        }
    }

    fn zeros_read(offset: u64, len: usize) -> Vec<u64> {
        let mut bytes = vec![0; len];
        masked().read_at(offset, &mut bytes).unwrap();
        (offset..)
            .zip(bytes)
            .filter(|&(_, byte)| byte == 0)
            .map(|(at, _)| at)
            .collect()
    }

    #[test]
    fn a_read_that_starts_inside_unfree_data_reads_zeros_up_to_its_end() {
        assert_eq!(zeros_read(15, 10), (15..20).collect::<Vec<_>>());
    }

    #[test]
    fn a_read_that_ends_inside_unfree_data_reads_zeros_from_its_start() {
        assert_eq!(zeros_read(5, 10), (10..15).collect::<Vec<_>>());
    }

    #[test]
    fn a_read_across_two_stretches_of_unfree_data_reads_zeros_in_both() {
        let zeros: Vec<u64> = (10..20).chain(30..40).collect();
        assert_eq!(zeros_read(0, 100), zeros);
    }

    #[test]
    fn a_read_between_stretches_of_unfree_data_reads_the_image() {
        assert_eq!(zeros_read(20, 10), Vec::<u64>::new());
    }
}
