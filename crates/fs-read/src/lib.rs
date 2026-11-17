#![forbid(unsafe_code)]

mod erofs;
mod erofs_compressed;
mod erofs_raw;
mod error;
mod ext4;
mod ext4_raw;
mod image_bytes;
mod inode;
mod reader;
mod stored;
mod structure;
#[cfg(feature = "testing")]
pub mod testing;

pub use erofs_compressed::PclusterAlgorithm;
pub use error::{Corruption, FsReadError, UnknownMagic, UnsupportedLayout};
pub use stored::{Lz4Padding, RunCoding, StoredFile, StoredRun};

use std::fmt;
use std::path::Path;
use std::rc::Rc;

use byte_io::{Body, ByteSource, clamp_len};
use file_meta::Metadata;

use crate::erofs::{ErofsFiles, walk_erofs, walk_erofs_with_metadata};
use crate::ext4::{Ext4Files, LOST_AND_FOUND, walk_ext4, walk_ext4_with_metadata};

pub(crate) const IMAGE_ROOT: &str = "/";

#[derive(Clone)]
pub enum Entry {
    File { body: Rc<dyn Body> },
    Symlink { target: String },
    Dir,
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File { body } => f.debug_struct("File").field("len", &body.len()).finish(),
            Self::Symlink { target } => f.debug_struct("Symlink").field("target", target).finish(),
            Self::Dir => f.write_str("Dir"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct WalkedEntry<M = Metadata> {
    pub path: String,
    pub entry: Entry,
    pub metadata: M,
}

#[derive(Debug, Clone)]
pub struct Walked<M = Metadata> {
    pub root: M,
    pub entries: Vec<WalkedEntry<M>>,
}

impl<M> Walked<M> {
    #[must_use]
    pub fn without_lost_and_found(mut self) -> Self {
        self.entries
            .retain(|entry| !Path::new(&entry.path).starts_with(LOST_AND_FOUND));
        self
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Format {
    Erofs,
    Ext4,
}

impl fmt::Display for Format {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Erofs => "erofs",
            Self::Ext4 => "ext4",
        })
    }
}

pub const FORMAT_NAME: &str = "partition image";

pub fn sniff(image: &[u8]) -> Result<Format, FsReadError> {
    if erofs_raw::magic_word(image) == Some(erofs_raw::MAGIC) {
        return Ok(Format::Erofs);
    }
    if let Some(block_size) = ext4_raw::superblock_block_size(image) {
        return block_size.map(|_| Format::Ext4);
    }
    Err(FsReadError::UnknownMagic(UnknownMagic {
        head: image.first_chunk().copied(),
        at_1024: erofs_raw::magic_word(image),
        at_1080: ext4_raw::magic_word(image),
    }))
}

pub(crate) const SNIFF_LEN: usize = 2048;

pub fn sniff_source(source: &dyn ByteSource) -> Result<Format, FsReadError> {
    let mut head = vec![0; clamp_len(source.len(), SNIFF_LEN)];
    source.read_at(0, &mut head)?;
    sniff(&head)
}

enum Filesystem {
    Erofs(Rc<dyn ByteSource>),
    Ext4(Rc<dyn ByteSource>),
}

fn open_filesystem(source: Rc<dyn ByteSource>) -> Result<Filesystem, FsReadError> {
    Ok(match sniff_source(&*source)? {
        Format::Erofs => Filesystem::Erofs(source),
        Format::Ext4 => Filesystem::Ext4(source),
    })
}

pub fn walk(source: Rc<dyn ByteSource>) -> Result<Vec<(String, Entry)>, FsReadError> {
    let tree = match open_filesystem(source)? {
        Filesystem::Erofs(image) => walk_erofs(image)?,
        Filesystem::Ext4(image) => walk_ext4(image)?,
    };
    Ok(tree
        .entries
        .into_iter()
        .map(|walked| (walked.path, walked.entry))
        .collect())
}

pub fn walk_with_metadata(source: Rc<dyn ByteSource>) -> Result<Walked, FsReadError> {
    match open_filesystem(source)? {
        Filesystem::Erofs(image) => walk_erofs_with_metadata(image),
        Filesystem::Ext4(image) => walk_ext4_with_metadata(image),
    }
}

pub struct ImageFiles(Lookup);

enum Lookup {
    Erofs(ErofsFiles),
    Ext4(Box<Ext4Files>),
}

impl ImageFiles {
    pub fn open(source: Rc<dyn ByteSource>) -> Result<Self, FsReadError> {
        Ok(Self(match open_filesystem(source)? {
            Filesystem::Erofs(image) => Lookup::Erofs(ErofsFiles::open(image)?),
            Filesystem::Ext4(image) => Lookup::Ext4(Box::new(Ext4Files::open(image)?)),
        }))
    }

    pub fn file(&self, path: &str) -> Result<Option<Rc<dyn Body>>, FsReadError> {
        match &self.0 {
            Lookup::Erofs(files) => files.file(path),
            Lookup::Ext4(files) => files.file(path),
        }
    }

    pub fn stored_file(&self, path: &str) -> Result<Option<StoredFile>, FsReadError> {
        match &self.0 {
            Lookup::Erofs(files) => files.stored_file(path),
            Lookup::Ext4(files) => files.stored_file(path),
        }
    }
}
