use std::cell::{OnceCell, RefCell, RefMut};
use std::ops::{Range, RangeInclusive};
use std::rc::Rc;

use byte_io::{Body, BodyReader, ByteSource, SourceError, clamp_len, to_len};
use ext4_view::{Ext4, Ext4Error, File, FileType};
use file_meta::Metadata;

use crate::error::FsReadError;
use crate::ext4_raw::{ROOT_INODE, RawExt4};
use crate::inode::{NoMetadata, VisitedDirectories, join_relative};
use crate::reader::{ReadFailure, SourceReader};
use crate::{
    DataStart, Entry, FilePlace, Format, IMAGE_ROOT, ImageFile, InodeNumber, StoredFile, Walked,
    WalkedEntry,
};

const FILE_TYPE_MASK: u16 = 0o17_0000;
const FILE_TYPE_DIRECTORY: u16 = 0o04_0000;
const FILE_TYPE_REGULAR: u16 = 0o10_0000;
const FILE_TYPE_SYMLINK: u16 = 0o12_0000;

pub(crate) const LOST_AND_FOUND: &str = "lost+found";

#[derive(Clone, Copy)]
enum InodeKind {
    Directory,
    Regular,
    Symlink,
}

impl InodeKind {
    fn of_mode(mode: u16) -> Option<Self> {
        match mode & FILE_TYPE_MASK {
            FILE_TYPE_DIRECTORY => Some(Self::Directory),
            FILE_TYPE_REGULAR => Some(Self::Regular),
            FILE_TYPE_SYMLINK => Some(Self::Symlink),
            _ => None,
        }
    }

    fn of_file_type(file_type: FileType) -> Option<Self> {
        match file_type {
            FileType::Directory => Some(Self::Directory),
            FileType::Regular => Some(Self::Regular),
            FileType::Symlink => Some(Self::Symlink),
            FileType::BlockDevice
            | FileType::CharacterDevice
            | FileType::Fifo
            | FileType::Socket => None,
        }
    }
}

struct Child<Inode> {
    name: String,
    kind: InodeKind,
    inode: Inode,
}

trait Ext4Inodes {
    type Inode: Copy;
    type Metadata;

    fn root(&self) -> Self::Inode;

    fn children(
        &mut self,
        image: &Ext4Image,
        dir: Self::Inode,
        path: &str,
    ) -> Result<Vec<Child<Self::Inode>>, FsReadError>;

    fn read_metadata(&self, inode: Self::Inode, path: &str) -> Result<Self::Metadata, FsReadError>;
}

impl Ext4Inodes for NoMetadata {
    type Inode = ();
    type Metadata = ();

    fn root(&self) -> Self::Inode {}

    fn children(
        &mut self,
        image: &Ext4Image,
        (): (),
        path: &str,
    ) -> Result<Vec<Child<()>>, FsReadError> {
        let mut children = Vec::new();
        for entry in image
            .fs
            .read_dir(&join_path(path))
            .map_err(|error| image.walk_error(error))?
        {
            let entry = entry.map_err(|error| image.walk_error(error))?;
            let name = entry
                .file_name()
                .as_str()
                .map_err(|_| FsReadError::NonUtf8("path component"))?
                .to_owned();
            if name == "." || name == ".." {
                continue;
            }
            let file_type = entry.file_type().map_err(|error| image.walk_error(error))?;
            if let Some(kind) = InodeKind::of_file_type(file_type) {
                children.push(Child {
                    name,
                    kind,
                    inode: (),
                });
            }
        }
        Ok(children)
    }

    fn read_metadata(&self, (): (), _path: &str) -> Result<(), FsReadError> {
        Ok(())
    }
}

struct RawInodes {
    raw: RawExt4,
    visited: VisitedDirectories,
}

impl Ext4Inodes for RawInodes {
    type Inode = u32;
    type Metadata = Metadata;

    fn root(&self) -> u32 {
        ROOT_INODE
    }

    fn children(
        &mut self,
        _image: &Ext4Image,
        dir: u32,
        _path: &str,
    ) -> Result<Vec<Child<u32>>, FsReadError> {
        self.visited.enter(u64::from(dir))?;
        let mut children = Vec::new();
        for entry in self.raw.read_dir(dir)? {
            let name = String::from_utf8(entry.name)
                .map_err(|_| FsReadError::NonUtf8("path component"))?;
            if name == "." || name == ".." {
                continue;
            }
            if let Some(kind) = InodeKind::of_mode(self.raw.mode(entry.inode)?) {
                children.push(Child {
                    name,
                    kind,
                    inode: entry.inode,
                });
            }
        }
        Ok(children)
    }

    fn read_metadata(&self, inode: u32, path: &str) -> Result<Metadata, FsReadError> {
        self.raw.metadata(inode, path)
    }
}

fn join_path(rel: &str) -> String {
    format!("/{rel}")
}

#[derive(Clone)]
struct Ext4Image {
    fs: Ext4,
    failure: ReadFailure,
}

impl Ext4Image {
    fn load(source: Rc<dyn ByteSource>) -> Result<Self, FsReadError> {
        let reader = SourceReader::new(source);
        let failure = reader.failure();
        match Ext4::load(Box::new(reader)) {
            Ok(fs) => Ok(Self { fs, failure }),
            Err(error) => Err(failure.walk_error(error, FsReadError::LoadExt4)),
        }
    }

    fn walk_error(&self, error: Ext4Error) -> FsReadError {
        self.failure.walk_error(error, FsReadError::ReadExt4)
    }

    fn body_error(&self, error: Ext4Error) -> SourceError {
        self.failure.body_error(error)
    }

    fn body(&self, path: String) -> Result<Ext4Body, FsReadError> {
        let file = self
            .fs
            .open(&path)
            .map_err(|error| self.walk_error(error))?;
        Ok(Ext4Body {
            image: self.clone(),
            len: file.metadata().len(),
            path,
            walked: RefCell::new(file),
        })
    }
}

struct Ext4Body {
    image: Ext4Image,
    path: String,
    len: u64,
    walked: RefCell<File>,
}

impl Body for Ext4Body {
    fn len(&self) -> u64 {
        self.len
    }

    fn open(&self) -> Result<Box<dyn BodyReader + '_>, SourceError> {
        let file = match self.walked.try_borrow_mut() {
            Ok(mut walked) => {
                walked
                    .seek_to(0)
                    .map_err(|error| self.image.body_error(error))?;
                OpenFile::Walked(walked)
            }
            Err(_held_by_another_reader) => OpenFile::LookedUp(Box::new(
                self.image
                    .fs
                    .open(&self.path)
                    .map_err(|error| self.image.body_error(error))?,
            )),
        };
        Ok(Box::new(Ext4BodyReader {
            file,
            image: &self.image,
        }))
    }
}

enum OpenFile<'a> {
    Walked(RefMut<'a, File>),
    LookedUp(Box<File>),
}

impl OpenFile<'_> {
    fn file(&mut self) -> &mut File {
        match self {
            Self::Walked(file) => file,
            Self::LookedUp(file) => file,
        }
    }
}

struct Ext4BodyReader<'a> {
    file: OpenFile<'a>,
    image: &'a Ext4Image,
}

impl BodyReader for Ext4BodyReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, SourceError> {
        let Self { file, image } = self;
        let file = file.file();
        let mut filled = 0;
        while filled < buf.len() {
            let read = file
                .read_bytes(&mut buf[filled..])
                .map_err(|error| image.body_error(error))?;
            if read == 0 {
                break;
            }
            filled += read;
        }
        Ok(filled)
    }
}

/// The bytes of a file read from the image through where it stores them.
struct StoredBody {
    image: Rc<dyn ByteSource>,
    stored: StoredFile,
}

impl Body for StoredBody {
    fn len(&self) -> u64 {
        self.stored.size
    }

    fn open(&self) -> Result<Box<dyn BodyReader + '_>, SourceError> {
        Ok(Box::new(StoredBodyReader {
            body: self,
            position: 0,
            run: 0,
        }))
    }
}

struct StoredBodyReader<'a> {
    body: &'a StoredBody,
    position: u64,
    run: usize,
}

impl BodyReader for StoredBodyReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, SourceError> {
        let StoredFile { size, runs } = &self.body.stored;
        while runs
            .get(self.run)
            .is_some_and(|run| run.file_offset + run.len <= self.position)
        {
            self.run += 1;
        }
        let (part_end, stored_at) = match runs.get(self.run) {
            Some(run) if run.file_offset <= self.position => (
                run.file_offset + run.len,
                Some(run.image_offset + (self.position - run.file_offset)),
            ),
            Some(run) => (run.file_offset, None),
            None => (*size, None),
        };
        let part_len = clamp_len(part_end - self.position, buf.len());
        let part = &mut buf[..part_len];
        match stored_at {
            Some(at) => self.body.image.read_at(at, part)?,
            None => part.fill(0),
        }
        self.position += to_len(part.len());
        Ok(part.len())
    }
}

pub(crate) fn walk_ext4(source: Rc<dyn ByteSource>) -> Result<Walked<()>, FsReadError> {
    walk_tree(&Ext4Image::load(source)?, NoMetadata)
}

pub(crate) fn walk_ext4_with_metadata(source: Rc<dyn ByteSource>) -> Result<Walked, FsReadError> {
    let image = Ext4Image::load(Rc::clone(&source))?;
    let inodes = RawInodes {
        raw: RawExt4::open(source)?,
        visited: VisitedDirectories::new(Format::Ext4),
    };
    walk_tree(&image, inodes)
}

fn walk_tree<I: Ext4Inodes>(
    image: &Ext4Image,
    mut inodes: I,
) -> Result<Walked<I::Metadata>, FsReadError> {
    let root = inodes.root();
    let root_metadata = inodes.read_metadata(root, IMAGE_ROOT)?;
    let mut entries = Vec::new();
    walk_dir(image, &mut inodes, root, "", &mut entries)?;
    Ok(Walked {
        root: root_metadata,
        entries,
    })
}

fn walk_dir<I: Ext4Inodes>(
    image: &Ext4Image,
    inodes: &mut I,
    dir: I::Inode,
    prefix: &str,
    out: &mut Vec<WalkedEntry<I::Metadata>>,
) -> Result<(), FsReadError> {
    for child in inodes.children(image, dir, prefix)? {
        let rel = join_relative(prefix, &child.name);
        let entry = match child.kind {
            InodeKind::Directory => Entry::Dir,
            InodeKind::Regular => Entry::File {
                body: Rc::new(image.body(join_path(&rel))?),
            },
            InodeKind::Symlink => {
                let target = image
                    .fs
                    .read_link(&join_path(&rel))
                    .map_err(|error| image.walk_error(error))?;
                let target = target
                    .to_str()
                    .map_err(|_| FsReadError::NonUtf8("symlink target"))?
                    .to_owned();
                Entry::Symlink { target }
            }
        };
        let metadata = inodes.read_metadata(child.inode, &rel)?;
        out.push(WalkedEntry {
            path: rel.clone(),
            entry,
            metadata,
        });
        if matches!(child.kind, InodeKind::Directory) {
            walk_dir(image, inodes, child.inode, &rel, out)?;
        }
    }
    Ok(())
}

pub(crate) struct Ext4Files {
    image: Ext4Image,
    source: Rc<dyn ByteSource>,
    raw: OnceCell<Rc<RawExt4>>,
}

pub(crate) struct Ext4FilePlace {
    raw: Rc<RawExt4>,
    number: u32,
}

impl Ext4FilePlace {
    pub(crate) fn data_start(&self) -> Result<Option<DataStart>, FsReadError> {
        self.raw.data_start(self.number)
    }

    pub(crate) fn data_ranges(&self) -> Result<Vec<Range<u64>>, FsReadError> {
        self.raw.data_ranges(self.number)
    }

    pub(crate) fn inode(&self) -> InodeNumber {
        InodeNumber::new(u64::from(self.number))
    }

    pub(crate) fn span(&self) -> Result<RangeInclusive<u64>, FsReadError> {
        self.raw.span(self.number)
    }
}

impl Ext4Files {
    pub(crate) fn open(source: Rc<dyn ByteSource>) -> Result<Self, FsReadError> {
        Ok(Self {
            image: Ext4Image::load(Rc::clone(&source))?,
            source,
            raw: OnceCell::new(),
        })
    }

    fn raw(&self) -> Result<&Rc<RawExt4>, FsReadError> {
        if let Some(raw) = self.raw.get() {
            return Ok(raw);
        }
        let raw = Rc::new(RawExt4::open(Rc::clone(&self.source))?);
        Ok(self.raw.get_or_init(|| raw))
    }

    pub(crate) fn stored_file(&self, path: &str) -> Result<Option<StoredFile>, FsReadError> {
        self.regular_inode(path)?
            .map(|number| self.raw()?.stored_file(number))
            .transpose()
    }

    pub(crate) fn file(&self, path: &str) -> Result<Option<ImageFile>, FsReadError> {
        self.regular_inode(path)?
            .map(|number| {
                Ok(ImageFile {
                    body: Rc::new(self.image.body(join_path(path))?),
                    place: FilePlace::Ext4(Ext4FilePlace {
                        raw: Rc::clone(self.raw()?),
                        number,
                    }),
                })
            })
            .transpose()
    }

    pub(crate) fn file_by_inode(
        &self,
        inode: InodeNumber,
    ) -> Result<Option<ImageFile>, FsReadError> {
        let raw = self.raw()?;
        self.regular_inode_numbered(inode)?
            .map(|number| {
                Ok(ImageFile {
                    body: Rc::new(StoredBody {
                        image: Rc::clone(&self.source),
                        stored: raw.stored_file(number)?,
                    }),
                    place: FilePlace::Ext4(Ext4FilePlace {
                        raw: Rc::clone(raw),
                        number,
                    }),
                })
            })
            .transpose()
    }

    /// The number of the inode `inode` names, `None` when the image has no inode of that number
    /// or the inode is free or no regular file.
    fn regular_inode_numbered(&self, inode: InodeNumber) -> Result<Option<u32>, FsReadError> {
        let raw = self.raw()?;
        let Some(number) = raw.inode_number(inode) else {
            return Ok(None);
        };
        let mode = raw.mode_in_use(number)?;
        Ok(mode
            .and_then(InodeKind::of_mode)
            .is_some_and(|kind| matches!(kind, InodeKind::Regular))
            .then_some(number))
    }

    fn regular_inode(&self, path: &str) -> Result<Option<u32>, FsReadError> {
        let raw = self.raw()?;
        let mut number = ROOT_INODE;
        for name in path.split('/') {
            if !matches!(
                InodeKind::of_mode(raw.mode(number)?),
                Some(InodeKind::Directory)
            ) {
                return Ok(None);
            }
            let found = raw
                .read_dir(number)?
                .into_iter()
                .find(|entry| entry.name == name.as_bytes());
            let Some(entry) = found else {
                return Ok(None);
            };
            number = entry.inode;
        }
        let is_regular = matches!(
            InodeKind::of_mode(raw.mode(number)?),
            Some(InodeKind::Regular)
        );
        Ok(is_regular.then_some(number))
    }
}
