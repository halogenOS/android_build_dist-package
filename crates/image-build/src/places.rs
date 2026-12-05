// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::iter;
use std::rc::Rc;

use byte_io::ByteSource;
use fs_read::{ImageFiles, RunCoding, StoredFile, StoredRun};

use crate::erofs_queue::{RunNotAtQueueHead, queued_lens};
use crate::{FileToFill, ImageBuildError};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Place {
    pub(crate) file: usize,
    pub(crate) run: StoredRun,
    pub(crate) queued_len: Option<usize>,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct TakenPlace(Place);

pub(crate) fn find_places(
    image: &Rc<dyn ByteSource>,
    files: &[FileToFill<'_>],
) -> Result<Vec<Place>, ImageBuildError> {
    let image_files = ImageFiles::open(Rc::clone(image)).map_err(ImageBuildError::OpenImage)?;
    let mut places = Vec::new();
    for (index, file) in files.iter().enumerate() {
        let stored = image_files
            .stored_file(file.path.as_str())
            .map_err(|source| ImageBuildError::StoredFile {
                path: file.path.clone(),
                source,
            })?
            .ok_or_else(|| ImageBuildError::NotRegularFile {
                path: file.path.clone(),
            })?;
        if let Some(content_size) = iter::once(file.content.size())
            .chain(file.installed_len())
            .find(|size| *size != stored.size)
        {
            return Err(ImageBuildError::SizeDiffers {
                path: file.path.clone(),
                image_size: stored.size,
                content_size,
            });
        }
        let queued =
            queued_lens_of(&stored).map_err(|off_queue| ImageBuildError::RunNotAtQueueHead {
                path: file.path.clone(),
                file_offset: off_queue.file_offset,
            })?;
        places.extend(stored.runs.iter().enumerate().map(|(n, run)| Place {
            file: index,
            run: *run,
            queued_len: queued.as_ref().map(|lens| lens[n]),
        }));
    }
    arrange_places(places, image.len()).map_err(|TakenPlace(place)| ImageBuildError::PlaceTaken {
        path: files[place.file].path.clone(),
        image_offset: place.run.image_offset,
    })
}

fn queued_lens_of(stored: &StoredFile) -> Result<Option<Vec<usize>>, RunNotAtQueueHead> {
    let block_len = stored.runs.iter().find_map(|run| match run.coding {
        RunCoding::Lz4 { stored_len, .. } => Some(stored_len),
        RunCoding::Plain => None,
    });
    block_len
        .map(|block_len| queued_lens(stored.size, &stored.runs, block_len))
        .transpose()
}

fn arrange_places(mut places: Vec<Place>, image_len: u64) -> Result<Vec<Place>, TakenPlace> {
    places.sort_by_key(|place| place.run.image_offset);
    places.dedup_by(|place, before| place.run.image_range() == before.run.image_range());
    let mut free_from = 0;
    for place in &places {
        let range = place.run.image_range();
        if range.start < free_from || range.end > image_len {
            return Err(TakenPlace(*place));
        }
        free_from = range.end;
    }
    Ok(places)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn place(file: usize, image_offset: u64, len: u64) -> Place {
        Place {
            file,
            run: StoredRun {
                file_offset: 0,
                len,
                image_offset,
                coding: RunCoding::Plain,
            },
            queued_len: None,
        }
    }

    #[test]
    fn places_are_put_in_the_order_of_the_image() {
        let arranged = arrange_places(vec![place(0, 8192, 10), place(1, 0, 4096)], 16384);
        assert_eq!(arranged, Ok(vec![place(1, 0, 4096), place(0, 8192, 10)]));
    }

    #[test]
    fn a_place_of_the_same_bytes_as_the_one_before_is_written_once() {
        let arranged = arrange_places(vec![place(0, 4096, 100), place(1, 4096, 100)], 8192);
        assert_eq!(arranged, Ok(vec![place(0, 4096, 100)]));
    }

    #[test]
    fn a_place_on_part_of_the_one_before_is_taken() {
        let arranged = arrange_places(vec![place(0, 0, 4096), place(1, 4000, 4096)], 16384);
        assert_eq!(arranged, Err(TakenPlace(place(1, 4000, 4096))));
    }

    #[test]
    fn a_place_behind_the_end_of_the_image_is_taken() {
        let arranged = arrange_places(vec![place(0, 4096, 4097)], 8192);
        assert_eq!(arranged, Err(TakenPlace(place(0, 4096, 4097))));
    }
}
