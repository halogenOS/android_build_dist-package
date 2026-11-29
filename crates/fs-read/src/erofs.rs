use std::cell::{OnceCell, RefCell};
use std::ops::{Range, RangeInclusive};
use std::rc::Rc;

use byte_io::{Body, BodyReader, ByteSource, SourceError, to_len};
use file_meta::Metadata;
use lamfold::{BlockCache, FileKind, FoldError, FoldFrontend, NoVerifier, NodeId, SubstrateCtx};
use lamfold_erofs::Erofs;

use crate::erofs_compressed::CompressedReader;
use crate::erofs_raw::{Nid, RawErofs};
use crate::error::FsReadError;
use crate::inode::{NoMetadata, VisitedDirectories, join_relative};
use crate::reader::{ReadFailure, SourceReader};
use crate::{
    DataStart, Entry, FilePlace, Format, IMAGE_ROOT, ImageFile, InodeNumber, StoredFile, Walked,
    WalkedEntry,
};

trait ErofsInodes {
    type Metadata;

    fn read_metadata(&self, nid: Nid, path: &str) -> Result<Self::Metadata, FsReadError>;
}

impl ErofsInodes for NoMetadata {
    type Metadata = ();

    fn read_metadata(&self, _nid: Nid, _path: &str) -> Result<(), FsReadError> {
        Ok(())
    }
}

impl ErofsInodes for RawErofs {
    type Metadata = Metadata;

    fn read_metadata(&self, nid: Nid, path: &str) -> Result<Metadata, FsReadError> {
        self.metadata(nid, path)
    }
}

fn with_context<T>(operation: impl FnOnce(&mut SubstrateCtx<'_>) -> T) -> T {
    let mut cache = BlockCache::new(0);
    let verifier = NoVerifier;
    operation(&mut SubstrateCtx {
        cache: &mut cache,
        verifier: &verifier,
    })
}

fn open_erofs(reader: &SourceReader) -> Result<Erofs<SourceReader>, FoldError> {
    with_context(|cx| Erofs::open(reader.clone(), cx))
}

struct ErofsVolume {
    failure: ReadFailure,
    fs: RefCell<Erofs<SourceReader>>,
    source: Rc<dyn ByteSource>,
    raw: OnceCell<RawErofs>,
}

impl ErofsVolume {
    fn open(source: Rc<dyn ByteSource>) -> Result<Rc<Self>, FsReadError> {
        let reader = SourceReader::new(Rc::clone(&source));
        let failure = reader.failure();
        let fs = open_erofs(&reader)
            .map_err(|error| failure.walk_error(error, FsReadError::OpenErofs))?;
        Ok(Rc::new(Self {
            failure,
            fs: RefCell::new(fs),
            source,
            raw: OnceCell::new(),
        }))
    }

    fn with_fs<T>(
        &self,
        operation: impl FnOnce(&mut Erofs<SourceReader>, &mut SubstrateCtx<'_>) -> Result<T, FoldError>,
    ) -> Result<T, FoldError> {
        with_context(|cx| operation(&mut self.fs.borrow_mut(), cx))
    }

    fn raw(&self) -> Result<&RawErofs, FsReadError> {
        if let Some(raw) = self.raw.get() {
            return Ok(raw);
        }
        let raw = RawErofs::open(Rc::clone(&self.source))?;
        Ok(self.raw.get_or_init(|| raw))
    }

    fn walk_error(&self, error: FoldError, otherwise: fn(FoldError) -> FsReadError) -> FsReadError {
        self.failure.walk_error(error, otherwise)
    }

    fn body_error(&self, error: FoldError) -> SourceError {
        self.failure.body_error(error)
    }
}

struct ErofsBody {
    volume: Rc<ErofsVolume>,
    node: NodeId,
    len: u64,
}

impl Body for ErofsBody {
    fn len(&self) -> u64 {
        self.len
    }

    fn open(&self) -> Result<Box<dyn BodyReader + '_>, SourceError> {
        let compressed = self
            .volume
            .raw()?
            .compressed_file(Nid::from_node(self.node))?;
        let reader: Box<dyn BodyReader + '_> = match compressed {
            Some(file) => Box::new(CompressedReader::open(file, self.len)?),
            None => Box::new(ErofsBodyReader {
                body: self,
                position: 0,
            }),
        };
        Ok(reader)
    }
}

struct ErofsBodyReader<'a> {
    body: &'a ErofsBody,
    position: u64,
}

impl BodyReader for ErofsBodyReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, SourceError> {
        let volume = &self.body.volume;
        let read = volume
            .with_fs(|fs, cx| fs.read_at(self.body.node, self.position, buf, cx))
            .map_err(|error| volume.body_error(error))?;
        self.position += to_len(read);
        Ok(read)
    }
}

pub(crate) fn walk_erofs(source: Rc<dyn ByteSource>) -> Result<Walked<()>, FsReadError> {
    walk_with(source, &NoMetadata)
}

pub(crate) fn walk_erofs_with_metadata(source: Rc<dyn ByteSource>) -> Result<Walked, FsReadError> {
    let raw = RawErofs::open(Rc::clone(&source))?;
    walk_with(source, &raw)
}

fn walk_with<I: ErofsInodes>(
    source: Rc<dyn ByteSource>,
    inodes: &I,
) -> Result<Walked<I::Metadata>, FsReadError> {
    let volume = ErofsVolume::open(source)?;
    let root = Nid::from_node(volume.fs.borrow().root());
    let root_metadata = inodes.read_metadata(root, IMAGE_ROOT)?;
    let mut walk = ErofsWalk {
        volume,
        inodes,
        visited: VisitedDirectories::new(Format::Erofs),
        entries: Vec::new(),
    };
    walk.walk_dir(root, "")?;
    Ok(Walked {
        root: root_metadata,
        entries: walk.entries,
    })
}

struct ErofsWalk<'a, I: ErofsInodes> {
    volume: Rc<ErofsVolume>,
    inodes: &'a I,
    visited: VisitedDirectories,
    entries: Vec<WalkedEntry<I::Metadata>>,
}

impl<I: ErofsInodes> ErofsWalk<'_, I> {
    fn walk_dir(&mut self, dir: Nid, prefix: &str) -> Result<(), FsReadError> {
        self.visited.enter(dir.node())?;
        let listing = self
            .volume
            .with_fs(|fs, cx| fs.read_dir(dir.node(), cx))
            .map_err(|error| self.volume.walk_error(error, FsReadError::WalkErofs))?;
        for child in listing {
            if child.name == "." || child.name == ".." {
                continue;
            }
            let rel = join_relative(prefix, &child.name);
            let node = Nid::from_node(child.node);
            let entry = match child.kind {
                FileKind::Directory => Entry::Dir,
                FileKind::Regular => Entry::File {
                    body: self.file_body(node)?,
                },
                FileKind::Symlink => Entry::Symlink {
                    target: self.read_symlink(node)?,
                },
                FileKind::Other => continue,
            };
            let metadata = self.inodes.read_metadata(node, &rel)?;
            self.entries.push(WalkedEntry {
                path: rel.clone(),
                entry,
                metadata,
            });
            if child.kind == FileKind::Directory {
                self.walk_dir(node, &rel)?;
            }
        }
        Ok(())
    }

    fn file_body(&self, node: Nid) -> Result<Rc<dyn Body>, FsReadError> {
        let size = self
            .volume
            .with_fs(|fs, cx| fs.metadata(node.node(), cx))
            .map_err(|error| self.volume.walk_error(error, FsReadError::WalkErofs))?
            .size;
        Ok(Rc::new(ErofsBody {
            volume: Rc::clone(&self.volume),
            node: node.node(),
            len: size,
        }))
    }

    fn read_symlink(&self, node: Nid) -> Result<String, FsReadError> {
        let target = self
            .volume
            .with_fs(|fs, cx| fs.read_link(node.node(), cx))
            .map_err(|error| self.volume.walk_error(error, FsReadError::WalkErofs))?
            .ok_or(FsReadError::MissingSymlinkTarget)?;
        String::from_utf8(target).map_err(|_| FsReadError::NonUtf8("symlink target"))
    }
}

pub(crate) struct ErofsFiles(Rc<ErofsVolume>);

pub(crate) struct ErofsFilePlace {
    volume: Rc<ErofsVolume>,
    nid: Nid,
}

impl ErofsFilePlace {
    pub(crate) fn data_start(&self) -> Result<Option<DataStart>, FsReadError> {
        self.volume.raw()?.data_start(self.nid)
    }

    pub(crate) fn data_ranges(&self) -> Result<Vec<Range<u64>>, FsReadError> {
        self.volume.raw()?.data_ranges(self.nid)
    }

    pub(crate) const fn inode(&self) -> InodeNumber {
        InodeNumber::new(self.nid.node())
    }

    pub(crate) fn span(&self) -> Result<RangeInclusive<u64>, FsReadError> {
        self.volume.raw()?.span(self.nid)
    }
}

impl ErofsFiles {
    pub(crate) fn open(source: Rc<dyn ByteSource>) -> Result<Self, FsReadError> {
        ErofsVolume::open(source).map(Self)
    }

    pub(crate) fn file(&self, path: &str) -> Result<Option<ImageFile>, FsReadError> {
        Ok(self
            .find_regular(path)?
            .map(|(node, len)| self.image_file(node, len)))
    }

    pub(crate) fn file_by_inode(
        &self,
        inode: InodeNumber,
    ) -> Result<Option<ImageFile>, FsReadError> {
        let volume = &self.0;
        let node = inode.get();
        if !volume.raw()?.holds_inode(Nid::from_node(node)) {
            return Ok(None);
        }
        let metadata = volume
            .with_fs(|fs, cx| fs.metadata(node, cx))
            .map_err(|error| volume.walk_error(error, FsReadError::WalkErofs))?;
        Ok((metadata.kind == FileKind::Regular).then(|| self.image_file(node, metadata.size)))
    }

    fn image_file(&self, node: NodeId, len: u64) -> ImageFile {
        ImageFile {
            body: Rc::new(ErofsBody {
                volume: Rc::clone(&self.0),
                node,
                len,
            }),
            place: FilePlace::Erofs(ErofsFilePlace {
                volume: Rc::clone(&self.0),
                nid: Nid::from_node(node),
            }),
        }
    }

    pub(crate) fn stored_file(&self, path: &str) -> Result<Option<StoredFile>, FsReadError> {
        self.find_regular(path)?
            .map(|(node, _len)| self.0.raw()?.stored_file(Nid::from_node(node)))
            .transpose()
    }

    fn find_regular(&self, path: &str) -> Result<Option<(NodeId, u64)>, FsReadError> {
        let volume = &self.0;
        let found = volume.with_fs(|fs, cx| {
            let mut node = fs.root();
            for name in path.split('/') {
                match fs.lookup(node, name, cx)? {
                    Some(child) => node = child,
                    None => return Ok(None),
                }
            }
            let metadata = fs.metadata(node, cx)?;
            Ok((metadata.kind == FileKind::Regular).then_some((node, metadata.size)))
        });
        match found {
            Ok(found) => Ok(found),
            Err(FoldError::NotDirectory) => Ok(None),
            Err(error) => Err(volume.walk_error(error, FsReadError::WalkErofs)),
        }
    }
}
