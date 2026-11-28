// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::io::Write;
use std::rc::Rc;

use byte_io::{Body, ByteSource, READ_PIECE_LEN, clamp_len, to_len};
use fs_read::{Lz4Padding, RunCoding};
use lz4hc::CompressError;
use release::WrittenImage;
use sha256::RunningDigest;

use crate::content_window::ContentWindow;
use crate::places::Place;
use crate::{FileToFill, ImageBuildError};

/// Writes the bytes of an image from `start` on to `out`. The bytes before `start` are not read
/// where they can be skipped, and are dropped where they are made together with later bytes.
pub(crate) struct ImageWriter<'a> {
    image: &'a dyn ByteSource,
    start: u64,
    out: &'a mut dyn Write,
    digest: RunningDigest,
    /// The offset in the image of the next byte made by the writer.
    position: u64,
    on_progress: &'a mut dyn FnMut(u64),
}

impl<'a> ImageWriter<'a> {
    pub(crate) fn new(
        image: &'a dyn ByteSource,
        start: u64,
        out: &'a mut dyn Write,
        on_progress: &'a mut dyn FnMut(u64),
    ) -> Self {
        Self {
            image,
            start,
            out,
            digest: RunningDigest::default(),
            position: 0,
            on_progress,
        }
    }

    pub(crate) fn write_places(
        &mut self,
        files: &[FileToFill<'_>],
        contents: &[Rc<dyn Body>],
        places: &[Place],
    ) -> Result<(), ImageBuildError> {
        let mut places_left = vec![0_usize; files.len()];
        for place in places {
            places_left[place.file] += 1;
        }
        let mut windows: Vec<Option<ContentWindow<'_>>> = files.iter().map(|_| None).collect();
        for place in places {
            if place.run.image_range().end <= self.start {
                places_left[place.file] -= 1;
                continue;
            }
            let file = &files[place.file];
            let content_error = |source| ImageBuildError::Content {
                path: file.path.clone(),
                source,
            };
            self.copy_free_bytes(place.run.image_offset)?;
            let window = match &mut windows[place.file] {
                Some(window) => window,
                empty => empty
                    .insert(ContentWindow::open(&*contents[place.file]).map_err(content_error)?),
            };
            self.write_place(file, window, place)?;
            places_left[place.file] -= 1;
            if places_left[place.file] == 0 {
                windows[place.file] = None;
            }
        }
        Ok(())
    }

    pub(crate) fn finish(mut self) -> Result<WrittenImage, ImageBuildError> {
        self.copy_free_bytes(self.image.len())?;
        Ok(WrittenImage {
            sha256: self.digest.finish(),
            size: self.position.saturating_sub(self.start),
        })
    }

    /// Moves past the bytes up to `end` that lie before the start, without making them.
    fn skip_before_start(&mut self, end: u64) {
        if self.position < self.start {
            self.position = self.start.min(end);
        }
    }

    fn copy_free_bytes(&mut self, end: u64) -> Result<(), ImageBuildError> {
        self.skip_before_start(end);
        let mut buffer = vec![0; READ_PIECE_LEN.get()];
        while self.position < end {
            let piece = &mut buffer[..clamp_len(end - self.position, READ_PIECE_LEN.get())];
            self.image
                .read_at(self.position, piece)
                .map_err(ImageBuildError::ReadFreeBytes)?;
            self.write(piece)?;
        }
        Ok(())
    }

    fn write_place(
        &mut self,
        file: &FileToFill<'_>,
        window: &mut ContentWindow<'_>,
        place: &Place,
    ) -> Result<(), ImageBuildError> {
        let content_error = |source| ImageBuildError::Content {
            path: file.path.clone(),
            source,
        };
        let run = place.run;
        match run.coding {
            RunCoding::Plain => {
                self.skip_before_start(run.image_offset + run.len);
                let end = run.file_offset + run.len;
                let mut at = run.file_offset + (self.position - run.image_offset);
                while at < end {
                    let piece_len = clamp_len(end - at, READ_PIECE_LEN.get());
                    let piece = window.range(at, piece_len).map_err(content_error)?;
                    self.write(piece)?;
                    at += to_len(piece_len);
                }
                Ok(())
            }
            RunCoding::Lz4 {
                stored_len,
                padding,
            } => {
                let queued_len = place
                    .queued_len
                    .expect("find_places replays the queue of every file with an LZ4 run");
                let queued = window
                    .range(run.file_offset, queued_len)
                    .map_err(content_error)?;
                let (pcluster, recompressed_len) = compress_pcluster(queued, stored_len, padding)
                    .map_err(|source| ImageBuildError::Compress {
                    path: file.path.clone(),
                    file_offset: run.file_offset,
                    source,
                })?;
                if recompressed_len != run.len {
                    return Err(ImageBuildError::Recompressed {
                        path: file.path.clone(),
                        file_offset: run.file_offset,
                        recompressed_len,
                        image_len: run.len,
                    });
                }
                self.write(&pcluster)
            }
        }
    }

    /// Writes the part of `bytes`, the bytes of the image at the position, that lies from the start
    /// on.
    fn write(&mut self, bytes: &[u8]) -> Result<(), ImageBuildError> {
        let before_start = clamp_len(self.start.saturating_sub(self.position), bytes.len());
        let kept = &bytes[before_start..];
        self.out.write_all(kept).map_err(ImageBuildError::Output)?;
        self.digest.update(kept);
        self.position += to_len(bytes.len());
        (self.on_progress)(self.position);
        Ok(())
    }
}

fn compress_pcluster(
    queued: &[u8],
    stored_len: usize,
    padding: Lz4Padding,
) -> Result<(Vec<u8>, u64), CompressError> {
    let block = lz4hc::compress_level_9_to_fit(queued, stored_len)?;
    Ok((padding.pad(block.bytes, stored_len), to_len(block.consumed)))
}
