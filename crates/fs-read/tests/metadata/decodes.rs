// SPDX-License-Identifier: GPL-3.0-only

use std::cell::Cell;
use std::rc::Rc;

use byte_io::{ByteSource, MemorySource, SourceError, read_all, to_len};
use fs_read::{Entry, walk};

use crate::ext4_image::{
    Ext4Layout, FAR_APART_FILES, FAR_APART_STRIDE_BLOCKS, far_apart_content, far_apart_ext4,
};

struct OperationSource {
    image: MemorySource,
    operation_len: u64,
    kept: Cell<Option<u64>>,
    decodes: Cell<usize>,
}

impl OperationSource {
    fn new(bytes: Vec<u8>, operation_len: u64) -> Self {
        Self {
            image: MemorySource::new(bytes),
            operation_len,
            kept: Cell::new(None),
            decodes: Cell::new(0),
        }
    }

    fn count_decodes(&self, offset: u64, len: u64) {
        if let Some(last_byte) = (offset + len).checked_sub(1) {
            for operation in offset / self.operation_len..=last_byte / self.operation_len {
                if self.kept.replace(Some(operation)) != Some(operation) {
                    self.decodes.set(self.decodes.get() + 1);
                }
            }
        }
    }
}

impl ByteSource for OperationSource {
    fn len(&self) -> u64 {
        self.image.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), SourceError> {
        self.count_decodes(offset, to_len(buf.len()));
        self.image.read_at(offset, buf)
    }

    fn read_up_to(&self, offset: u64, len: u64) -> Result<Vec<u8>, SourceError> {
        self.count_decodes(offset, len);
        self.image.read_up_to(offset, len)
    }
}

#[test]
fn ext4_bodies_read_in_the_order_of_their_blocks_decode_each_operation_of_their_content_once() {
    let operation_len = to_len(FAR_APART_STRIDE_BLOCKS * Ext4Layout::DEFAULT.block_size);
    let source = Rc::new(OperationSource::new(far_apart_ext4().bytes, operation_len));
    let entries = walk(Rc::<OperationSource>::clone(&source)).unwrap();
    let decodes_of_the_walk = source.decodes.get();

    assert_eq!(entries.len(), FAR_APART_FILES.len());
    for ((path, entry), (name, _, byte)) in entries.iter().zip(FAR_APART_FILES) {
        let Entry::File { body } = entry else {
            panic!("{path} is not a file");
        };
        assert_eq!(path, name);
        assert_eq!(read_all(body.as_ref()).unwrap(), far_apart_content(byte));
    }

    assert_eq!(
        source.decodes.get() - decodes_of_the_walk,
        FAR_APART_FILES.len()
    );
}
