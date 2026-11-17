// SPDX-License-Identifier: GPL-3.0-or-later

use std::num::NonZeroUsize;

#[derive(Debug)]
pub struct Scratch {
    bytes: Box<[u8]>,
    len: NonZeroUsize,
}

impl Scratch {
    #[must_use]
    pub fn new(len: NonZeroUsize) -> Self {
        Self {
            bytes: vec![0; len.get()].into_boxed_slice(),
            len,
        }
    }

    #[must_use]
    pub fn len(&self) -> NonZeroUsize {
        self.len
    }

    pub(crate) fn bytes(&mut self) -> &mut [u8] {
        &mut self.bytes
    }
}
