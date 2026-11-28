// SPDX-License-Identifier: GPL-3.0-only

//! The reading of compressed EROFS files, in each index form and layout, and the reported faults.

mod failures;
mod inodes;
mod layouts;

use std::rc::Rc;

use byte_io::{Body, SourceError, read_all, to_len};
use fs_read::testing::bytes::incompressible;
use fs_read::testing::erofs_compressed::{
    CompressedImage, Extent, FILE_NAME, Head, IndexKind, Stored, lz4_literals, lz4_repeating,
    repeated,
};
use fs_read::testing::source_of;
use fs_read::{Corruption, Entry, Format, FsReadError, UnsupportedLayout, walk};
use lamfold::{BlockCache, FoldFrontend, NoVerifier, SliceSource, SubstrateCtx};
use lamfold_erofs::Erofs;

const UNIT_LEN: u8 = 8;

struct File {
    image: CompressedImage,
    content: Vec<u8>,
}

impl File {
    fn new(index: IndexKind) -> Self {
        Self {
            image: CompressedImage::new(0, index),
            content: Vec::new(),
        }
    }

    fn push(&mut self, head: Head, stored: Stored, decoded: &[u8]) {
        self.image.extents.push(Extent {
            start: to_len(self.content.len()),
            head,
            stored: self.image.stored.len(),
        });
        self.image.stored.push(stored);
        self.content.extend_from_slice(decoded);
    }

    fn seed(&self) -> u8 {
        u8::try_from(self.image.extents.len() + 1).unwrap()
    }

    fn repeating_as(&mut self, head: Head, len: usize, blocks: usize) {
        let seed = self.seed();
        let unit: Vec<u8> = (0..UNIT_LEN)
            .map(|n| seed.wrapping_mul(37).wrapping_add(n))
            .collect();
        let stored = Stored::lz4(lz4_repeating(&unit, len), blocks);
        self.push(head, stored, &repeated(&unit, len));
    }

    fn repeating(&mut self, len: usize, blocks: usize) {
        self.repeating_as(Head::Head1, len, blocks);
    }

    fn literals(&mut self, len: usize, blocks: usize) {
        let data = incompressible(len, u64::from(self.seed()));
        let stored = Stored::lz4(lz4_literals(&data), blocks);
        self.push(Head::Head1, stored, &data);
    }

    fn plain(&mut self, len: usize, blocks: usize) {
        let data = incompressible(len, u64::from(self.seed()));
        self.push(Head::Plain, Stored::plain(data.clone(), blocks), &data);
    }

    fn finish(mut self) -> (CompressedImage, Vec<u8>) {
        self.image.size = to_len(self.content.len());
        (self.image, self.content)
    }
}

fn small_file(index: IndexKind) -> (CompressedImage, Vec<u8>) {
    let mut file = File::new(index);
    file.repeating(3000, 1);
    file.finish()
}

fn file_body(image: Vec<u8>) -> Rc<dyn Body> {
    walk(source_of(image))
        .unwrap()
        .into_iter()
        .find_map(|(path, entry)| match entry {
            Entry::File { body } if path == FILE_NAME => Some(body),
            _ => None,
        })
        .expect("the image has the file")
}

fn read_file(image: Vec<u8>) -> Result<Vec<u8>, SourceError> {
    read_all(file_body(image).as_ref())
}

fn lamfold_content(image: &[u8]) -> Vec<u8> {
    let mut cache = BlockCache::new(0);
    let verifier = NoVerifier;
    let mut cx = SubstrateCtx {
        cache: &mut cache,
        verifier: &verifier,
    };
    let mut erofs = Erofs::open(SliceSource::new(image), &mut cx).unwrap();
    let root = erofs.root();
    let node = erofs
        .lookup(root, FILE_NAME, &mut cx)
        .unwrap()
        .expect("lamfold lists the file");
    let size = usize::try_from(erofs.metadata(node, &mut cx).unwrap().size).unwrap();
    let mut content = vec![0; size];
    let mut filled = 0;
    while filled < size {
        let read = erofs
            .read_at(node, to_len(filled), &mut content[filled..], &mut cx)
            .unwrap();
        assert!(read > 0, "lamfold ends before the size of the file");
        filled += read;
    }
    content
}

fn assert_same_bytes(actual: &[u8], expected: &[u8], reader: &str) {
    assert!(
        actual == expected,
        "{reader} read other bytes than the file has: {} bytes against {}",
        actual.len(),
        expected.len()
    );
}

fn assert_read_as(image: &CompressedImage, content: &[u8]) {
    assert_same_bytes(&read_file(image.build()).unwrap(), content, "fs-read");
}

fn assert_both_read_as(image: &CompressedImage, content: &[u8]) {
    assert_read_as(image, content);
    assert_same_bytes(&lamfold_content(&image.build()), content, "lamfold-erofs");
}

fn corruption_of(error: &SourceError) -> Corruption {
    let SourceError::Structure { source } = error else {
        panic!("the read must fail with an invalid structure: {error:?}");
    };
    let Some(FsReadError::Corrupt {
        format: Format::Erofs,
        kind,
    }) = source
        .get_ref()
        .and_then(|cause| cause.downcast_ref::<FsReadError>())
    else {
        panic!("the structure must be a damaged erofs image: {error:?}");
    };
    *kind
}

fn unsupported_layout_of(error: &SourceError) -> UnsupportedLayout {
    let SourceError::Unsupported { format, source } = error else {
        panic!("the read must fail with an unsupported layout: {error:?}");
    };
    assert_eq!(format, "erofs");
    let Some(FsReadError::Unsupported {
        format: Format::Erofs,
        kind,
    }) = source
        .get_ref()
        .and_then(|cause| cause.downcast_ref::<FsReadError>())
    else {
        panic!("the layout must be one of an erofs image: {error:?}");
    };
    *kind
}
