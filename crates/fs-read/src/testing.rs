// SPDX-License-Identifier: GPL-3.0-only

/// Little-endian writes into image bytes and bytes that do not compress.
pub mod bytes;
/// A builder of an EROFS image with one compressed file.
pub mod erofs_compressed;
/// The structures of an EROFS image: superblock, inodes and directory entries.
pub mod erofs_image;

use std::rc::Rc;

pub use byte_io::testing::{FAILURE_MESSAGE, FAILURE_NAME, FailingSource, RecordingSource};
use byte_io::{Body, ByteSource, MemorySource, read_all};
use file_meta::Metadata;

use crate::ext4_raw::{MAGIC, SB_LOG_BLOCK_SIZE, SB_MAGIC, SUPERBLOCK_AT};
use crate::{Entry, Lz4Padding, RunCoding, StoredFile, WalkedEntry};

const EXT4_HEAD_LEN: usize = 4096;

/// A source of `bytes` in memory.
#[must_use]
pub fn source_of(bytes: Vec<u8>) -> Rc<dyn ByteSource> {
    Rc::new(MemorySource::new(bytes))
}

/// A walked path with the bytes of a file read, to compare in a test.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReadEntry {
    /// A regular file.
    File {
        /// The bytes of the file.
        content: Vec<u8>,
    },
    /// A symbolic link.
    Symlink {
        /// The target of the link.
        target: String,
    },
    /// A directory.
    Dir,
}

/// A walked path with the bytes of a file read and its metadata, to compare in a test.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReadWalkedEntry<M = Metadata> {
    /// The path from the root of the image.
    pub path: String,
    /// What the path is.
    pub entry: ReadEntry,
    /// The metadata of the path.
    pub metadata: M,
}

impl Entry {
    /// The entry, with the bytes of a file read.
    ///
    /// # Panics
    ///
    /// Panics when the body of a file cannot be read.
    #[must_use]
    pub fn read(&self) -> ReadEntry {
        match self {
            Self::File { body } => ReadEntry::File {
                content: read_all(body.as_ref()).expect("the body of a walked file can be read"),
            },
            Self::Symlink { target } => ReadEntry::Symlink {
                target: target.clone(),
            },
            Self::Dir => ReadEntry::Dir,
        }
    }
}

impl<M: Clone> WalkedEntry<M> {
    /// The walked path, with the bytes of a file read.
    #[must_use]
    pub fn read(&self) -> ReadWalkedEntry<M> {
        ReadWalkedEntry {
            path: self.path.clone(),
            entry: self.entry.read(),
            metadata: self.metadata.clone(),
        }
    }
}

/// The walked paths, with the bytes of each file read.
#[must_use]
pub fn read_walk(entries: &[(String, Entry)]) -> Vec<(String, ReadEntry)> {
    entries
        .iter()
        .map(|(path, entry)| (path.clone(), entry.read()))
        .collect()
}

/// The first 4096 bytes of an ext4 image whose superblock has the ext4 magic number and the block
/// size field `log_block_size`, and nothing else.
#[must_use]
pub fn ext4_head(log_block_size: u32) -> Vec<u8> {
    let mut head = vec![0; EXT4_HEAD_LEN];
    let log_block_size_at = SUPERBLOCK_AT + SB_LOG_BLOCK_SIZE;
    head[log_block_size_at..log_block_size_at + 4].copy_from_slice(&log_block_size.to_le_bytes());
    let magic_at = SUPERBLOCK_AT + SB_MAGIC;
    head[magic_at..magic_at + 2].copy_from_slice(&MAGIC.to_le_bytes());
    head
}

/// Reads `body` through two readers open at the same time, one byte from each in turn, and returns
/// the bytes of each reader.
///
/// # Panics
///
/// Panics when `body` cannot be opened twice or a reader fails.
#[must_use]
pub fn read_in_turns(body: &dyn Body) -> (Vec<u8>, Vec<u8>) {
    let mut first = body.open().expect("the body can be opened");
    let mut second = body.open().expect("the body can be opened a second time");
    let (mut first_bytes, mut second_bytes) = (Vec::new(), Vec::new());
    let mut byte = [0];
    loop {
        let first_read = first.read(&mut byte).expect("the first reader can read");
        first_bytes.extend_from_slice(&byte[..first_read]);
        let second_read = second.read(&mut byte).expect("the second reader can read");
        second_bytes.extend_from_slice(&byte[..second_read]);
        if first_read == 0 && second_read == 0 {
            return (first_bytes, second_bytes);
        }
    }
}

/// The content of `stored`, read from its runs in `image`.
///
/// # Panics
///
/// Panics when an offset or a length of `stored` does not fit a `usize`, when a run lies outside
/// `image` or the content, or when a compressed run cannot be decompressed.
#[must_use]
pub fn read_runs(image: &[u8], stored: &StoredFile) -> Vec<u8> {
    let to_usize = |value: u64| usize::try_from(value).unwrap();
    let mut content = vec![0; to_usize(stored.size)];
    for run in &stored.runs {
        let at = to_usize(run.image_offset);
        let file_range = to_usize(run.file_offset)..to_usize(run.file_offset + run.len);
        match run.coding {
            RunCoding::Plain => {
                content[file_range].copy_from_slice(&image[at..at + to_usize(run.len)]);
            }
            RunCoding::Lz4 {
                stored_len,
                padding,
            } => {
                let pcluster = &image[at..at + stored_len];
                let stream = match padding {
                    Lz4Padding::ZerosBefore => {
                        &pcluster[pcluster.iter().position(|&byte| byte != 0).unwrap()..]
                    }
                    Lz4Padding::ZerosAfter => pcluster,
                };
                let decoded = lz4_flex::block::decompress(stream, to_usize(run.len)).unwrap();
                content[file_range].copy_from_slice(&decoded);
            }
        }
    }
    content
}
