//! The files of an erofs or ext4 partition image: their paths, bytes and metadata, and where the
//! image stores the bytes of each file.

#![forbid(unsafe_code)]

mod erofs;
mod erofs_compressed;
mod erofs_raw;
mod error;
mod ext4;
mod ext4_raw;
mod image_bytes;
mod inode;
mod inode_number;
mod reader;
mod stored;
mod structure;
/// Builders of small erofs and ext4 images and readers of walked entries, for tests.
#[cfg(feature = "testing")]
pub mod testing;

pub use erofs_compressed::PclusterAlgorithm;
pub use error::{Corruption, FsReadError, UnknownMagic, UnsupportedLayout};
pub use inode_number::InodeNumber;
pub use stored::{DataStart, Lz4Padding, RunCoding, StoredFile, StoredRun};

use std::fmt;
use std::ops::{Range, RangeInclusive};
use std::path::Path;
use std::rc::Rc;

use byte_io::{Body, ByteSource, clamp_len};
use file_meta::Metadata;

use crate::erofs::{ErofsFilePlace, ErofsFiles, walk_erofs, walk_erofs_with_metadata};
use crate::ext4::{Ext4FilePlace, Ext4Files, LOST_AND_FOUND, walk_ext4, walk_ext4_with_metadata};

pub(crate) const IMAGE_ROOT: &str = "/";

/// What a path of a partition image is.
#[derive(Clone)]
pub enum Entry {
    /// A regular file.
    File {
        /// The bytes of the file.
        body: Rc<dyn Body>,
    },
    /// A symbolic link.
    Symlink {
        /// The target of the link.
        target: String,
    },
    /// A directory.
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

/// A path of a partition image, with what it is and its metadata.
#[derive(Debug, Clone)]
pub struct WalkedEntry<M = Metadata> {
    /// The path from the root of the image, starting with `/`.
    pub path: String,
    /// What the path is.
    pub entry: Entry,
    /// The metadata of the path.
    pub metadata: M,
}

/// Every path of a partition image below its root, with the metadata of the root.
#[derive(Debug, Clone)]
pub struct Walked<M = Metadata> {
    /// The metadata of the root directory.
    pub root: M,
    /// The paths below the root.
    pub entries: Vec<WalkedEntry<M>>,
}

impl<M> Walked<M> {
    /// The paths without `/lost+found` and the paths in it, which `mke2fs` makes in every ext4
    /// image.
    #[must_use]
    pub fn without_lost_and_found(mut self) -> Self {
        self.entries
            .retain(|entry| !Path::new(&entry.path).starts_with(LOST_AND_FOUND));
        self
    }
}

/// The file system format of a partition image.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Format {
    /// EROFS.
    Erofs,
    /// ext4.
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

/// The filesystem format of the image that starts with `image`.
///
/// # Errors
///
/// Fails when `image` starts with neither the erofs nor the ext4 magic, or when its ext4 superblock
/// has an invalid block size.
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

/// The filesystem format of the image in `source`, read from its first 2048 bytes.
///
/// # Errors
///
/// Fails when those bytes cannot be read, or as `sniff` does.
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

/// The path and entry of every file, directory and symbolic link in the filesystem image `source`.
///
/// # Errors
///
/// Fails when the format of `source` is unknown, as `sniff_source` does, or when the filesystem
/// cannot be read.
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

/// The entries of the filesystem image `source`, each with its metadata.
///
/// # Errors
///
/// Fails when the format of `source` is unknown, as `sniff_source` does, or when the filesystem or
/// the metadata of an entry cannot be read.
pub fn walk_with_metadata(source: Rc<dyn ByteSource>) -> Result<Walked, FsReadError> {
    match open_filesystem(source)? {
        Filesystem::Erofs(image) => walk_erofs_with_metadata(image),
        Filesystem::Ext4(image) => walk_ext4_with_metadata(image),
    }
}

/// A regular file of a partition image, read through the image.
pub struct ImageFile {
    /// The bytes of the file.
    pub body: Rc<dyn Body>,
    place: FilePlace,
}

enum FilePlace {
    Erofs(ErofsFilePlace),
    Ext4(Ext4FilePlace),
}

impl ImageFile {
    /// Where the image stores the first bytes of the file, to read several files in the order of
    /// their data on disk. `None` when the file stores no bytes, as an empty file or a file of only
    /// holes.
    ///
    /// # Errors
    ///
    /// Fails when the layout of the file cannot be read.
    pub fn data_start(&self) -> Result<Option<DataStart>, FsReadError> {
        match &self.place {
            FilePlace::Erofs(place) => place.data_start(),
            FilePlace::Ext4(place) => place.data_start(),
        }
    }

    /// The ranges of the image that contain the bytes of the file, in the order of the file, each
    /// whole block or compressed cluster that a read of the file decodes.
    ///
    /// # Errors
    ///
    /// Fails when the index or the block map of the file cannot be read.
    pub fn data_ranges(&self) -> Result<Vec<Range<u64>>, FsReadError> {
        match &self.place {
            FilePlace::Erofs(place) => place.data_ranges(),
            FilePlace::Ext4(place) => place.data_ranges(),
        }
    }

    /// The number of the inode of the file, by which [`ImageFiles::file_by_inode`] opens it.
    #[must_use]
    pub fn inode(&self) -> InodeNumber {
        match &self.place {
            FilePlace::Erofs(place) => place.inode(),
            FilePlace::Ext4(place) => place.inode(),
        }
    }

    /// The bytes of the image that the file opened by its inode reads, its first and its last byte
    /// as offsets in the image: its inode, the index of its data (the extent tree blocks or the
    /// indirect blocks of ext4, the compressed index of EROFS) and its data. The span of a file that stores no bytes is its
    /// inode.
    ///
    /// # Errors
    ///
    /// Fails when the inode, the index or the block map of the file cannot be read.
    pub fn span(&self) -> Result<RangeInclusive<u64>, FsReadError> {
        match &self.place {
            FilePlace::Erofs(place) => place.span(),
            FilePlace::Ext4(place) => place.span(),
        }
    }
}

/// A partition image opened to find its files by path.
pub struct ImageFiles(Lookup);

enum Lookup {
    Erofs(ErofsFiles),
    Ext4(Box<Ext4Files>),
}

impl ImageFiles {
    /// Opens the filesystem image `source` to find files in it by path.
    ///
    /// # Errors
    ///
    /// Fails when the format of `source` is unknown, as `sniff_source` does, or when the filesystem
    /// cannot be opened.
    pub fn open(source: Rc<dyn ByteSource>) -> Result<Self, FsReadError> {
        Ok(Self(match open_filesystem(source)? {
            Filesystem::Erofs(image) => Lookup::Erofs(ErofsFiles::open(image)?),
            Filesystem::Ext4(image) => Lookup::Ext4(Box::new(Ext4Files::open(image)?)),
        }))
    }

    /// The bytes of the regular file at `path`, or `None` when `path` is not a regular file.
    ///
    /// # Errors
    ///
    /// Fails when the directories on `path` or the file cannot be read.
    pub fn file(&self, path: &str) -> Result<Option<ImageFile>, FsReadError> {
        match &self.0 {
            Lookup::Erofs(files) => files.file(path),
            Lookup::Ext4(files) => files.file(path),
        }
    }

    /// Where the image stores the bytes of the regular file at `path`, or `None` when `path` is not
    /// a regular file.
    ///
    /// # Errors
    ///
    /// Fails when the directories on `path` or the layout of the file cannot be read.
    pub fn stored_file(&self, path: &str) -> Result<Option<StoredFile>, FsReadError> {
        match &self.0 {
            Lookup::Erofs(files) => files.stored_file(path),
            Lookup::Ext4(files) => files.stored_file(path),
        }
    }

    /// The regular file whose inode has the number `inode`, as [`ImageFile::inode`] gives it, or
    /// `None` when that inode is no regular file in use or the image has no inode of that number.
    /// Reads the inode and what reading the file needs, and no directory.
    ///
    /// # Errors
    ///
    /// Fails when the inode or the layout of the file cannot be read.
    pub fn file_by_inode(&self, inode: InodeNumber) -> Result<Option<ImageFile>, FsReadError> {
        match &self.0 {
            Lookup::Erofs(files) => files.file_by_inode(inode),
            Lookup::Ext4(files) => files.file_by_inode(inode),
        }
    }
}
