// SPDX-License-Identifier: GPL-3.0-only

use std::num::NonZeroUsize;

/// A buffer for reading pieces of a body, allocated once and used for every piece.
#[derive(Debug)]
pub struct Scratch {
    bytes: Box<[u8]>,
    len: NonZeroUsize,
}

impl Scratch {
    /// A buffer of `len` bytes.
    #[must_use]
    pub fn new(len: NonZeroUsize) -> Self {
        Self {
            bytes: vec![0; len.get()].into_boxed_slice(),
            len,
        }
    }

    /// The number of bytes of the buffer.
    #[must_use]
    pub fn len(&self) -> NonZeroUsize {
        self.len
    }

    pub(crate) fn bytes(&mut self) -> &mut [u8] {
        &mut self.bytes
    }
}
