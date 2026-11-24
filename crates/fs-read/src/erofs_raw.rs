use std::ops::RangeInclusive;
use std::rc::Rc;

use byte_io::{ByteSource, to_len, u32_le};
use file_meta::{Metadata, XATTR_INDEX_SECURITY, Xattr};
use lamfold::NodeId;

use crate::erofs_compressed::{CompressedFile, IndexLayout, first_pcluster_at, stored_runs};
use crate::error::{Corruption, FsReadError, UnsupportedLayout};
use crate::image_bytes::{ImageBytes, ReadWindow};
use crate::inode::RawInode;
use crate::structure::{Structure, StructureBytes};
use crate::{DataStart, Format, RunCoding, StoredFile, StoredRun};

const FORMAT: Format = Format::Erofs;

const SUPERBLOCK_AT: usize = 1024;
const SUPERBLOCK_LEN: usize = 128;
const SB_MAGIC: usize = 0;
pub(crate) const MAGIC: u32 = 0xE0F5_E1E2;
const SB_BLKSZBITS: usize = 12;
const SB_META_BLKADDR: usize = 40;
const SB_XATTR_BLKADDR: usize = 44;
const SB_FEATURE_INCOMPAT: usize = 80;
const INCOMPAT_LZ4_0PADDING: u32 = 0x0001;
const BLOCK_SIZE_BITS: RangeInclusive<u8> = 9..=16;

const SLOT_SIZE: usize = 32;
const COMPACT_INODE_SIZE: usize = 32;
const EXTENDED_INODE_SIZE: usize = 64;
const FORMAT_EXTENDED: u16 = 1;
const FORMAT_LAYOUT_SHIFT: u16 = 1;
const FORMAT_LAYOUT_MASK: u16 = 7;
const LAYOUT_FLAT_PLAIN: u16 = 0;
const LAYOUT_FLAT_INLINE: u16 = 2;
const LAYOUT_COMPRESSED_FULL: u16 = 1;
const LAYOUT_COMPRESSED_COMPACT: u16 = 3;
const LAYOUT_CHUNK_BASED: u16 = 4;
const CHUNK_BLOCK_BITS_MASK: u16 = 0x001F;
const CHUNK_TABLE_ALIGNMENT: u64 = 4;
const CHUNK_ADDRESS_SIZE: usize = 4;
const CHUNK_HOLE: u32 = u32::MAX;
const MAP_HEADER_ALIGNMENT: u64 = 8;
const INODE_FORMAT: usize = 0;
const INODE_XATTR_ICOUNT: usize = 2;
const INODE_MODE: usize = 4;
const INODE_SIZE: usize = 8;
const INODE_START_BLOCK: usize = 16;
const INODE_UID: usize = 24;
const COMPACT_INODE_GID: usize = 26;
const EXTENDED_INODE_GID: usize = 28;

const XATTR_HEADER_SIZE: usize = 12;
const XATTR_SHARED_COUNT: usize = 4;
const SHARED_ID_SIZE: usize = 4;
const XATTR_ENTRY_NAME_LEN: usize = 0;
const XATTR_ENTRY_INDEX: usize = 1;
const XATTR_ENTRY_VALUE_SIZE: usize = 2;
const XATTR_ENTRY_HEADER_SIZE: usize = 4;
const XATTR_LONG_PREFIX_FLAG: u8 = 0x80;
const XATTR_ALIGNMENT: usize = 4;

#[derive(Clone, Copy)]
pub(crate) struct Nid(u64);

impl Nid {
    pub(crate) const fn from_node(node: NodeId) -> Self {
        Self(node)
    }

    pub(crate) const fn node(self) -> NodeId {
        self.0
    }
}

pub(crate) fn magic_word(image: &[u8]) -> Option<u32> {
    u32_le(image, SUPERBLOCK_AT + SB_MAGIC)
}

struct InodeHead {
    at: u64,
    fixed: Structure,
    format: u16,
    xattr_icount: u16,
}

impl InodeHead {
    const fn is_extended(&self) -> bool {
        self.format & FORMAT_EXTENDED != 0
    }

    const fn layout(&self) -> u16 {
        (self.format >> FORMAT_LAYOUT_SHIFT) & FORMAT_LAYOUT_MASK
    }

    fn end_at(&self, image: &ImageBytes) -> Result<u64, FsReadError> {
        image.add(self.at, to_len(self.inode_size() + self.xattr_area_len()))
    }

    const fn inode_size(&self) -> usize {
        if self.is_extended() {
            EXTENDED_INODE_SIZE
        } else {
            COMPACT_INODE_SIZE
        }
    }

    fn xattr_area_len(&self) -> usize {
        match self.xattr_icount {
            0 => 0,
            icount => XATTR_HEADER_SIZE + usize::from(icount - 1) * XATTR_ALIGNMENT,
        }
    }
}

struct EntryHeader {
    name_len: usize,
    index: u8,
    value_len: usize,
}

impl EntryHeader {
    fn read(entry: StructureBytes<'_>) -> Result<Self, FsReadError> {
        let header = Self {
            name_len: usize::from(entry.u8(XATTR_ENTRY_NAME_LEN)?),
            index: entry.u8(XATTR_ENTRY_INDEX)?,
            value_len: usize::from(entry.u16(XATTR_ENTRY_VALUE_SIZE)?),
        };
        if header.index & XATTR_LONG_PREFIX_FLAG != 0 {
            return Err(entry.unsupported(UnsupportedLayout::XattrLongPrefix));
        }
        Ok(header)
    }

    fn unpadded_len(&self) -> usize {
        XATTR_ENTRY_HEADER_SIZE + self.name_len + self.value_len
    }

    fn stored_len(&self) -> usize {
        self.unpadded_len().next_multiple_of(XATTR_ALIGNMENT)
    }

    fn is_security(&self) -> bool {
        self.index == XATTR_INDEX_SECURITY
    }
}

struct XattrEntry {
    xattr: Option<(Xattr, Vec<u8>)>,
    stored_len: usize,
}

pub(crate) struct RawErofs {
    image: ImageBytes,
    block_size: usize,
    meta_blkaddr: u32,
    xattr_blkaddr: u32,
    lz4_zero_padding: bool,
    inodes: ReadWindow,
    shared: ReadWindow,
}

impl RawErofs {
    pub(crate) fn open(source: Rc<dyn ByteSource>) -> Result<Self, FsReadError> {
        let image = ImageBytes::new(source, FORMAT);
        let superblock = image.read(to_len(SUPERBLOCK_AT), SUPERBLOCK_LEN)?;
        let block_size_bits = superblock.u8(SB_BLKSZBITS)?;
        if !BLOCK_SIZE_BITS.contains(&block_size_bits) {
            return Err(superblock.corrupt(Corruption::BlockSizeBits {
                bits: block_size_bits,
            }));
        }
        let block_size = 1_usize << block_size_bits;
        Ok(Self {
            block_size,
            meta_blkaddr: superblock.u32(SB_META_BLKADDR)?,
            xattr_blkaddr: superblock.u32(SB_XATTR_BLKADDR)?,
            lz4_zero_padding: superblock.u32(SB_FEATURE_INCOMPAT)? & INCOMPAT_LZ4_0PADDING != 0,
            inodes: ReadWindow::new(image.clone(), block_size),
            shared: ReadWindow::new(image.clone(), block_size),
            image,
        })
    }

    pub(crate) fn metadata(&self, nid: Nid, path: &str) -> Result<Metadata, FsReadError> {
        self.read_raw_inode(nid)?.metadata(path)
    }

    fn locate_inode(&self, nid: Nid) -> Result<u64, FsReadError> {
        let meta_at = self
            .image
            .locate(0, u64::from(self.meta_blkaddr), self.block_size)?;
        self.image.locate(meta_at, nid.node(), SLOT_SIZE)
    }

    fn read_inode_head(&self, nid: Nid) -> Result<InodeHead, FsReadError> {
        let at = self.locate_inode(nid)?;
        let fixed = self.inodes.read(at, COMPACT_INODE_SIZE)?;
        Ok(InodeHead {
            at,
            format: fixed.u16(INODE_FORMAT)?,
            xattr_icount: fixed.u16(INODE_XATTR_ICOUNT)?,
            fixed,
        })
    }

    pub(crate) fn compressed_file(&self, nid: Nid) -> Result<Option<CompressedFile>, FsReadError> {
        let head = self.read_inode_head(nid)?;
        self.compressed_file_of(&head)
    }

    fn compressed_file_of(&self, head: &InodeHead) -> Result<Option<CompressedFile>, FsReadError> {
        let index = match head.layout() {
            LAYOUT_COMPRESSED_FULL => IndexLayout::Full,
            LAYOUT_COMPRESSED_COMPACT => IndexLayout::Compact,
            _ => return Ok(None),
        };
        let header_at = head
            .end_at(&self.image)?
            .checked_next_multiple_of(MAP_HEADER_ALIGNMENT)
            .ok_or_else(|| head.fixed.corrupt(Corruption::OffsetOverflows))?;
        Ok(Some(CompressedFile {
            image: self.image.clone(),
            block_size: self.block_size,
            lz4_zero_padding: self.lz4_zero_padding,
            index,
            header_at,
        }))
    }

    fn file_size(&self, head: &InodeHead) -> Result<u64, FsReadError> {
        Ok(if head.is_extended() {
            let extended = self.inodes.read(head.at, EXTENDED_INODE_SIZE)?;
            u64::from(extended.u32(INODE_SIZE)?) | (u64::from(extended.u32(INODE_SIZE + 4)?) << 32)
        } else {
            u64::from(head.fixed.u32(INODE_SIZE)?)
        })
    }

    fn blocks_at(&self, head: &InodeHead) -> Result<u64, FsReadError> {
        self.image.locate(
            0,
            u64::from(head.fixed.u32(INODE_START_BLOCK)?),
            self.block_size,
        )
    }

    pub(crate) fn data_start(&self, nid: Nid) -> Result<Option<DataStart>, FsReadError> {
        let head = self.read_inode_head(nid)?;
        let size = self.file_size(&head)?;
        if size == 0 {
            return Ok(None);
        }
        let image_offset = if let Some(file) = self.compressed_file_of(&head)? {
            first_pcluster_at(&file, size)?
        } else {
            match head.layout() {
                LAYOUT_FLAT_INLINE if size < to_len(self.block_size) => {
                    Some(head.end_at(&self.image)?)
                }
                LAYOUT_FLAT_PLAIN | LAYOUT_FLAT_INLINE => Some(self.blocks_at(&head)?),
                LAYOUT_CHUNK_BASED => self.first_chunk_at(&head, size)?,
                layout => {
                    return Err(head
                        .fixed
                        .unsupported(UnsupportedLayout::DataLayout { layout }));
                }
            }
        };
        Ok(image_offset.map(|image_offset| DataStart { image_offset }))
    }

    fn first_chunk_at(&self, head: &InodeHead, size: u64) -> Result<Option<u64>, FsReadError> {
        let format = head.fixed.u16(INODE_START_BLOCK)?;
        if format & !CHUNK_BLOCK_BITS_MASK != 0 {
            return Err(head
                .fixed
                .unsupported(UnsupportedLayout::ChunkFormat { format }));
        }
        let chunk_size = to_len(self.block_size) << (format & CHUNK_BLOCK_BITS_MASK);
        let table_at = head
            .end_at(&self.image)?
            .checked_next_multiple_of(CHUNK_TABLE_ALIGNMENT)
            .ok_or_else(|| head.fixed.corrupt(Corruption::OffsetOverflows))?;
        for chunk in 0..size.div_ceil(chunk_size) {
            let entry_at = self.image.locate(table_at, chunk, CHUNK_ADDRESS_SIZE)?;
            let blkaddr = self.inodes.read(entry_at, CHUNK_ADDRESS_SIZE)?.u32(0)?;
            if blkaddr != CHUNK_HOLE {
                return self
                    .image
                    .locate(0, u64::from(blkaddr), self.block_size)
                    .map(Some);
            }
        }
        Ok(None)
    }

    pub(crate) fn stored_file(&self, nid: Nid) -> Result<StoredFile, FsReadError> {
        let head = self.read_inode_head(nid)?;
        let size = self.file_size(&head)?;
        if let Some(file) = self.compressed_file_of(&head)? {
            return Ok(StoredFile {
                size,
                runs: stored_runs(&file, size)?,
            });
        }
        let blocks_at = self.blocks_at(&head)?;
        let block_len = match head.layout() {
            LAYOUT_FLAT_PLAIN => size,
            LAYOUT_FLAT_INLINE => {
                let block_size = to_len(self.block_size);
                size.saturating_sub(1) / block_size * block_size
            }
            layout => {
                return Err(head
                    .fixed
                    .unsupported(UnsupportedLayout::DataLayout { layout }));
            }
        };
        let runs = [
            (0, block_len, blocks_at),
            (block_len, size - block_len, head.end_at(&self.image)?),
        ]
        .into_iter()
        .filter(|&(_, len, _)| len > 0)
        .map(|(file_offset, len, image_offset)| StoredRun {
            file_offset,
            len,
            image_offset,
            coding: RunCoding::Plain,
        })
        .collect();
        Ok(StoredFile { size, runs })
    }

    fn read_raw_inode(&self, nid: Nid) -> Result<RawInode, FsReadError> {
        let head = self.read_inode_head(nid)?;
        let mode = head.fixed.u16(INODE_MODE)?;
        let (uid, gid) = if head.is_extended() {
            let extended = self.inodes.read(head.at, EXTENDED_INODE_SIZE)?;
            (extended.u32(INODE_UID)?, extended.u32(EXTENDED_INODE_GID)?)
        } else {
            (
                u32::from(head.fixed.u16(INODE_UID)?),
                u32::from(head.fixed.u16(COMPACT_INODE_GID)?),
            )
        };
        let xattrs = match head.xattr_icount {
            0 => Vec::new(),
            1 => {
                return Err(head
                    .fixed
                    .unsupported(UnsupportedLayout::XattrAreaWithoutEntries));
            }
            _ => {
                let area_at = self.image.add(head.at, to_len(head.inode_size()))?;
                let area = self.inodes.read(area_at, head.xattr_area_len())?;
                self.read_xattrs(area.as_view())?
            }
        };
        Ok(RawInode {
            mode,
            uid,
            gid,
            xattrs,
        })
    }

    fn read_xattrs(&self, area: StructureBytes<'_>) -> Result<Vec<(Xattr, Vec<u8>)>, FsReadError> {
        let shared_count = usize::from(area.u8(XATTR_SHARED_COUNT)?);
        let inline_at = XATTR_HEADER_SIZE + shared_count * SHARED_ID_SIZE;
        if inline_at > area.len() {
            return Err(area.corrupt(Corruption::SharedAttributesPastArea));
        }
        let mut xattrs = Vec::new();
        let mut at = inline_at;
        while at < area.len() {
            let entry = Self::read_entry(area.tail(at)?)?;
            xattrs.extend(entry.xattr);
            at += entry.stored_len;
        }
        let shared_at = self
            .image
            .locate(0, u64::from(self.xattr_blkaddr), self.block_size)?;
        for n in 0..shared_count {
            let id = area.u32(XATTR_HEADER_SIZE + n * SHARED_ID_SIZE)?;
            let entry_at = self
                .image
                .locate(shared_at, u64::from(id), XATTR_ALIGNMENT)?;
            xattrs.extend(self.read_shared_entry(entry_at)?);
        }
        Ok(xattrs)
    }

    fn read_shared_entry(&self, at: u64) -> Result<Option<(Xattr, Vec<u8>)>, FsReadError> {
        let header_bytes = self.shared.read(at, XATTR_ENTRY_HEADER_SIZE)?;
        let header = EntryHeader::read(header_bytes.as_view())?;
        if !header.is_security() {
            return Ok(None);
        }
        let entry = self.shared.read_up_to(at, header.unpadded_len())?;
        Ok(Self::read_entry(entry.as_view())?.xattr)
    }

    fn read_entry(entry: StructureBytes<'_>) -> Result<XattrEntry, FsReadError> {
        let header = EntryHeader::read(entry)?;
        let mut xattr = None;
        if header.is_security() {
            let name = entry.slice(XATTR_ENTRY_HEADER_SIZE, header.name_len)?;
            if let Some(model_xattr) = Xattr::from_security_suffix(name) {
                let value_at = XATTR_ENTRY_HEADER_SIZE + header.name_len;
                let value = entry.slice(value_at, header.value_len)?;
                xattr = Some((model_xattr, value.to_vec()));
            }
        }
        Ok(XattrEntry {
            xattr,
            stored_len: header.stored_len(),
        })
    }
}
