// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use byte_io::{Body, BodyPass, READ_PIECE_LEN, Scratch, SourceError, index_within, to_len};

pub(crate) struct ContentWindow<'a> {
    content: &'a dyn Body,
    pass: BodyPass<'a>,
    scratch: Scratch,
    kept: Vec<u8>,
    kept_start: u64,
}

impl<'a> ContentWindow<'a> {
    pub(crate) fn open(content: &'a dyn Body) -> Result<Self, SourceError> {
        Ok(Self {
            content,
            pass: BodyPass::open(content)?,
            scratch: Scratch::new(READ_PIECE_LEN),
            kept: Vec::new(),
            kept_start: 0,
        })
    }

    pub(crate) fn range(&mut self, offset: u64, len: usize) -> Result<&[u8], SourceError> {
        if offset < self.kept_start {
            *self = Self::open(self.content)?;
        }
        let kept_end = self.kept_start + to_len(self.kept.len());
        if offset >= kept_end {
            self.kept.clear();
            let _inside_the_length =
                self.pass
                    .visit_next(offset - kept_end, &mut self.scratch, |_piece| {
                        Ok::<(), SourceError>(())
                    })?;
            self.kept_start = offset;
        } else if offset - self.kept_start > to_len(self.kept.len()) / 2 {
            let dropped = index_within(offset - self.kept_start, self.kept.len())?;
            self.kept.copy_within(dropped.., 0);
            self.kept.truncate(self.kept.len() - dropped);
            self.kept_start = offset;
        }
        let start = index_within(offset - self.kept_start, self.kept.len())?;
        let missing = (start + len).saturating_sub(self.kept.len());
        let kept = &mut self.kept;
        let _inside_the_length =
            self.pass
                .visit_next(to_len(missing), &mut self.scratch, |piece| {
                    kept.extend_from_slice(piece);
                    Ok::<(), SourceError>(())
                })?;
        Ok(&self.kept[start..start + len])
    }
}
