use std::ops::{Range, RangeInclusive};
use std::rc::Rc;

use byte_io::{ByteSource, clamp_len, to_len, u16_le, u32_le};
use file_meta::{Metadata, XATTR_INDEX_SECURITY, Xattr};

use crate::error::{Corruption, FsReadError, UnsupportedLayout};
use crate::image_bytes::{ImageBytes, ReadWindow};
use crate::inode::RawInode;
use crate::stored::span_of;
use crate::structure::{Structure, StructureBytes};
use crate::{DataStart, Format, InodeNumber, RunCoding, StoredFile, StoredRun};

const FORMAT: Format = Format::Ext4;

pub(crate) const SUPERBLOCK_AT: usize = 1024;
const SUPERBLOCK_LEN: usize = 1024;
pub(crate) const SB_MAGIC: usize = 0x38;
pub(crate) const MAGIC: u16 = 0xEF53;
const SB_INODES_COUNT: usize = 0x00;
const SB_FIRST_DATA_BLOCK: usize = 0x14;
pub(crate) const SB_LOG_BLOCK_SIZE: usize = 0x18;
const SB_INODES_PER_GROUP: usize = 0x28;
const SB_REV_LEVEL: usize = 0x4C;
const GOOD_OLD_REV: u32 = 0;
const SB_INODE_SIZE: usize = 0x58;
const SB_FEATURE_INCOMPAT: usize = 0x60;
const SB_DESC_SIZE: usize = 0xFE;
const INCOMPAT_64BIT: u32 = 0x80;
const BASE_BLOCK_SIZE: usize = 1024;
const MAX_LOG_BLOCK_SIZE: u32 = 6;

const MIN_DESCRIPTOR_SIZE: usize = 32;
const MIN_64BIT_DESCRIPTOR_SIZE: usize = 64;
const GD_INODE_TABLE_LOW: usize = 0x08;
const GD_INODE_TABLE_HIGH: usize = 0x28;

pub(crate) const ROOT_INODE: u32 = 2;
const BASE_INODE_SIZE: usize = 128;
const INODE_MODE: usize = 0x00;
const INODE_UID_LOW: usize = 0x02;
const INODE_SIZE_LOW: usize = 0x04;
const INODE_GID_LOW: usize = 0x18;
const INODE_LINKS_COUNT: usize = 0x1A;
const INODE_FLAGS: usize = 0x20;
const INODE_BLOCK_MAP: usize = 0x28;
const INODE_BLOCK_MAP_LEN: usize = 60;
const INODE_FILE_ACL_LOW: usize = 0x68;
const INODE_SIZE_HIGH: usize = 0x6C;
const INODE_FILE_ACL_HIGH: usize = 0x76;
const INODE_UID_HIGH: usize = 0x78;
const INODE_GID_HIGH: usize = 0x7A;
const INODE_EXTRA_ISIZE: usize = 0x80;
const INODE_FLAG_EXTENTS: u32 = 0x8_0000;
const INODE_FLAG_INLINE_DATA: u32 = 0x1000_0000;

const XATTR_MAGIC: u32 = 0xEA02_0000;
const XATTR_MAGIC_AT: usize = 0;
const XATTR_MAGIC_SIZE: usize = 4;
const XATTR_BODY_MIN_SIZE: usize = 8;
const XATTR_BLOCK_HEADER_SIZE: usize = 32;
const XATTR_ENTRY_NAME_LEN: usize = 0x00;
const XATTR_ENTRY_INDEX: usize = 0x01;
const XATTR_ENTRY_VALUE_OFFSET: usize = 0x02;
const XATTR_ENTRY_VALUE_INODE: usize = 0x04;
const XATTR_ENTRY_VALUE_SIZE: usize = 0x08;
const XATTR_ENTRY_HEADER_SIZE: usize = 16;
const XATTR_ENTRIES_END: u32 = 0;
const XATTR_ALIGNMENT: usize = 4;
const XATTR_INDEX_SYSTEM: u8 = 7;
const INLINE_DATA_XATTR_NAME: &[u8] = b"data";

const EXTENT_MAGIC: u16 = 0xF30A;
const EXTENT_HEADER_MAGIC: usize = 0x00;
const EXTENT_HEADER_ENTRIES: usize = 0x02;
const EXTENT_HEADER_DEPTH: usize = 0x06;
const EXTENT_HEADER_SIZE: usize = 12;
const EXTENT_SIZE: usize = 12;
const EXTENT_INDEX_LEAF_LOW: usize = 0x04;
const EXTENT_INDEX_LEAF_HIGH: usize = 0x08;
const EXTENT_LEAF_BLOCK: usize = 0x00;
const EXTENT_LEAF_LEN: usize = 0x04;
const EXTENT_LEAF_START_HIGH: usize = 0x06;
const EXTENT_LEAF_START_LOW: usize = 0x08;
const EXTENT_UNINITIALIZED_LEN: u16 = 32768;
const MAX_EXTENT_DEPTH: u16 = 5;
const BLOCK_MAP_DIRECT_SLOTS: usize = 12;
const BLOCK_MAP_SLOTS: usize = 15;
const BLOCK_MAP_SLOT_SIZE: usize = 4;

const DIR_ENTRY_INODE: usize = 0x00;
const DIR_ENTRY_RECORD_LEN: usize = 0x04;
const DIR_ENTRY_NAME_LEN: usize = 0x06;
const DIR_ENTRY_HEADER_SIZE: usize = 8;
const DIR_ENTRY_ALIGNMENT: usize = 4;
const UNUSED_DIR_ENTRY_INODE: u32 = 0;

pub(crate) struct DirectoryEntry {
    pub(crate) name: Vec<u8>,
    pub(crate) inode: u32,
}

struct Extent {
    logical: u32,
    start: u64,
    len: u16,
    initialized: bool,
}

struct ExtentTree {
    leaves: Vec<Extent>,
    node_blocks: Vec<u64>,
}

/// Where the bytes of a file lie in the image, and the blocks of its map that a reader goes
/// through to find them: the index blocks of its extent tree or the indirect blocks of its block
/// map.
struct FileMap {
    runs: Vec<StoredRun>,
    map_blocks: Vec<u64>,
}

/// An extended attribute entry at `at` in `region`, whose value offset counts from the start of
/// `region`.
#[derive(Clone, Copy)]
struct XattrEntryAt<'a> {
    region: StructureBytes<'a>,
    at: usize,
}

impl<'a> XattrEntryAt<'a> {
    fn index(self) -> Result<u8, FsReadError> {
        self.region.u8(self.at + XATTR_ENTRY_INDEX)
    }

    fn name_len(self) -> Result<usize, FsReadError> {
        Ok(usize::from(self.region.u8(self.at + XATTR_ENTRY_NAME_LEN)?))
    }

    fn name(self) -> Result<&'a [u8], FsReadError> {
        self.region
            .slice(self.at + XATTR_ENTRY_HEADER_SIZE, self.name_len()?)
    }

    fn value_inode(self) -> Result<u32, FsReadError> {
        self.region.u32(self.at + XATTR_ENTRY_VALUE_INODE)
    }

    /// The offset of the value in the region and its length.
    fn value(self) -> Result<(usize, usize), FsReadError> {
        let value_at = usize::from(self.region.u16(self.at + XATTR_ENTRY_VALUE_OFFSET)?);
        let value_len = self.region.size(u64::from(
            self.region.u32(self.at + XATTR_ENTRY_VALUE_SIZE)?,
        ))?;
        Ok((value_at, value_len))
    }
}

fn xattr_entries(
    region: StructureBytes<'_>,
    entries_at: usize,
) -> Result<Vec<XattrEntryAt<'_>>, FsReadError> {
    let mut entries = Vec::new();
    let mut at = entries_at;
    while region.u32(at)? != XATTR_ENTRIES_END {
        let entry = XattrEntryAt { region, at };
        at += (XATTR_ENTRY_HEADER_SIZE + entry.name_len()?).next_multiple_of(XATTR_ALIGNMENT);
        entries.push(entry);
    }
    Ok(entries)
}

fn inode_size_of(inode: StructureBytes<'_>) -> Result<u64, FsReadError> {
    Ok(u64::from(inode.u32(INODE_SIZE_LOW)?) | (u64::from(inode.u32(INODE_SIZE_HIGH)?) << 32))
}

pub(crate) fn magic_word(image: &[u8]) -> Option<u16> {
    u16_le(image, SUPERBLOCK_AT + SB_MAGIC)
}

pub(crate) fn superblock_block_size(image: &[u8]) -> Option<Result<usize, FsReadError>> {
    if magic_word(image) != Some(MAGIC) {
        return None;
    }
    u32_le(image, SUPERBLOCK_AT + SB_LOG_BLOCK_SIZE).map(block_size_of)
}

fn block_size_of(log_block_size: u32) -> Result<usize, FsReadError> {
    if log_block_size > MAX_LOG_BLOCK_SIZE {
        let kind = Corruption::BlockSizeTooLarge { log_block_size };
        return Err(FsReadError::corrupt(FORMAT, kind));
    }
    Ok(BASE_BLOCK_SIZE << log_block_size)
}

pub(crate) struct RawExt4 {
    image: ImageBytes,
    block_size: usize,
    inodes_count: u32,
    inodes_per_group: u32,
    inode_size: usize,
    descriptor_size: usize,
    descriptors_at: u64,
    has_64bit_descriptors: bool,
    descriptors: ReadWindow,
    inode_table: ReadWindow,
    attribute_blocks: ReadWindow,
    directory_blocks: ReadWindow,
}

impl RawExt4 {
    pub(crate) fn open(source: Rc<dyn ByteSource>) -> Result<Self, FsReadError> {
        let image = ImageBytes::new(source, FORMAT);
        let superblock = image.read(to_len(SUPERBLOCK_AT), SUPERBLOCK_LEN)?;
        let block_size = block_size_of(superblock.u32(SB_LOG_BLOCK_SIZE)?)?;
        let first_data_block = u64::from(superblock.u32(SB_FIRST_DATA_BLOCK)?);
        let inodes_per_group = superblock.u32(SB_INODES_PER_GROUP)?;
        if inodes_per_group == 0 {
            return Err(superblock.corrupt(Corruption::NoInodesInBlockGroup));
        }
        let inode_size = match superblock.u32(SB_REV_LEVEL)? {
            GOOD_OLD_REV => BASE_INODE_SIZE,
            _ => usize::from(superblock.u16(SB_INODE_SIZE)?),
        };
        if !(BASE_INODE_SIZE..=block_size).contains(&inode_size) {
            return Err(superblock.corrupt(Corruption::InodeSize { size: inode_size }));
        }
        let has_64bit_descriptors = superblock.u32(SB_FEATURE_INCOMPAT)? & INCOMPAT_64BIT != 0;
        let descriptor_size = if has_64bit_descriptors {
            usize::from(superblock.u16(SB_DESC_SIZE)?)
        } else {
            MIN_DESCRIPTOR_SIZE
        };
        if descriptor_size < MIN_DESCRIPTOR_SIZE {
            return Err(superblock.corrupt(Corruption::DescriptorSize {
                size: descriptor_size,
            }));
        }
        let descriptors_at = image.locate(0, first_data_block + 1, block_size)?;
        Ok(Self {
            block_size,
            inodes_count: superblock.u32(SB_INODES_COUNT)?,
            inodes_per_group,
            inode_size,
            descriptor_size,
            descriptors_at,
            has_64bit_descriptors,
            descriptors: ReadWindow::new(image.clone(), block_size),
            inode_table: ReadWindow::new(image.clone(), block_size),
            attribute_blocks: ReadWindow::new(image.clone(), block_size),
            directory_blocks: ReadWindow::new(image.clone(), block_size),
            image,
        })
    }

    fn inode(&self, number: u32) -> Result<Structure, FsReadError> {
        self.inode_table
            .read(self.inode_at(number)?, self.inode_size)
    }

    fn inode_at(&self, number: u32) -> Result<u64, FsReadError> {
        let index = number
            .checked_sub(1)
            .ok_or_else(|| self.image.corrupt(Corruption::InodeNumberZero))?;
        if number > self.inodes_count {
            return Err(self.image.corrupt(Corruption::InodeNumberPastCount {
                number,
                count: self.inodes_count,
            }));
        }
        let group = u64::from(index / self.inodes_per_group);
        let index_in_group = u64::from(index % self.inodes_per_group);
        let descriptor_at = self
            .image
            .locate(self.descriptors_at, group, self.descriptor_size)?;
        let descriptor = self.descriptors.read(descriptor_at, self.descriptor_size)?;
        let mut table = u64::from(descriptor.u32(GD_INODE_TABLE_LOW)?);
        if self.has_64bit_descriptors && self.descriptor_size >= MIN_64BIT_DESCRIPTOR_SIZE {
            table |= u64::from(descriptor.u32(GD_INODE_TABLE_HIGH)?) << 32;
        }
        let table_at = self.image.locate(0, table, self.block_size)?;
        self.image.locate(table_at, index_in_group, self.inode_size)
    }

    fn block_through(&self, window: &ReadWindow, number: u64) -> Result<Structure, FsReadError> {
        let at = self.image.locate(0, number, self.block_size)?;
        window.read(at, self.block_size)
    }

    pub(crate) fn mode(&self, number: u32) -> Result<u16, FsReadError> {
        self.inode(number)?.u16(INODE_MODE)
    }

    pub(crate) fn metadata(&self, number: u32, path: &str) -> Result<Metadata, FsReadError> {
        let inode = self.inode(number)?;
        self.read_raw_inode(inode.as_view())?.metadata(path)
    }

    fn read_raw_inode(&self, inode: StructureBytes<'_>) -> Result<RawInode, FsReadError> {
        let uid =
            u32::from(inode.u16(INODE_UID_LOW)?) | (u32::from(inode.u16(INODE_UID_HIGH)?) << 16);
        let gid =
            u32::from(inode.u16(INODE_GID_LOW)?) | (u32::from(inode.u16(INODE_GID_HIGH)?) << 16);
        Ok(RawInode {
            mode: inode.u16(INODE_MODE)?,
            uid,
            gid,
            xattrs: self.read_xattrs(inode)?,
        })
    }

    /// Where the extended attribute entries that `inode` stores start in it, `None` when it
    /// stores none.
    fn inode_xattrs_at(&self, inode: StructureBytes<'_>) -> Result<Option<usize>, FsReadError> {
        if self.inode_size <= BASE_INODE_SIZE {
            return Ok(None);
        }
        let extra_size = usize::from(inode.u16(INODE_EXTRA_ISIZE)?);
        let body_at = BASE_INODE_SIZE + extra_size;
        if !extra_size.is_multiple_of(XATTR_ALIGNMENT) || body_at > self.inode_size {
            return Err(inode.corrupt(Corruption::InodeExtraSize { size: extra_size }));
        }
        let has_entries = body_at + XATTR_BODY_MIN_SIZE <= self.inode_size
            && inode.u32(body_at + XATTR_MAGIC_AT)? == XATTR_MAGIC;
        Ok(has_entries.then_some(body_at + XATTR_MAGIC_SIZE))
    }

    fn read_xattrs(&self, inode: StructureBytes<'_>) -> Result<Vec<(Xattr, Vec<u8>)>, FsReadError> {
        let mut xattrs = Vec::new();
        if let Some(entries_at) = self.inode_xattrs_at(inode)? {
            Self::read_entries(inode.tail(entries_at)?, 0, &mut xattrs)?;
        }
        let file_acl = u64::from(inode.u32(INODE_FILE_ACL_LOW)?)
            | (u64::from(inode.u16(INODE_FILE_ACL_HIGH)?) << 32);
        if file_acl != 0 {
            let block = self.block_through(&self.attribute_blocks, file_acl)?;
            if block.u32(XATTR_MAGIC_AT)? != XATTR_MAGIC {
                return Err(block.corrupt(Corruption::XattrBlockMagic));
            }
            Self::read_entries(block.as_view(), XATTR_BLOCK_HEADER_SIZE, &mut xattrs)?;
        }
        Ok(xattrs)
    }

    fn read_entries(
        region: StructureBytes<'_>,
        entries_at: usize,
        out: &mut Vec<(Xattr, Vec<u8>)>,
    ) -> Result<(), FsReadError> {
        for entry in xattr_entries(region, entries_at)? {
            if entry.index()? != XATTR_INDEX_SECURITY {
                continue;
            }
            let Some(xattr) = Xattr::from_security_suffix(entry.name()?) else {
                continue;
            };
            if entry.value_inode()? != 0 {
                return Err(region.unsupported(UnsupportedLayout::XattrValueInInode { xattr }));
            }
            let (value_at, value_len) = entry.value()?;
            out.push((xattr, region.slice(value_at, value_len)?.to_vec()));
        }
        Ok(())
    }

    /// Where the bytes of a file stored in `inode` past those in its block map lie in the inode:
    /// the offset and the length of the value of its `system.data` attribute, `None` when the
    /// inode does not store that attribute.
    fn inline_data_tail(
        &self,
        inode: StructureBytes<'_>,
    ) -> Result<Option<(usize, usize)>, FsReadError> {
        let Some(entries_at) = self.inode_xattrs_at(inode)? else {
            return Ok(None);
        };
        for entry in xattr_entries(inode.tail(entries_at)?, 0)? {
            if entry.index()? == XATTR_INDEX_SYSTEM && entry.name()? == INLINE_DATA_XATTR_NAME {
                let (value_at, value_len) = entry.value()?;
                return Ok(Some((entries_at + value_at, value_len)));
            }
        }
        Ok(None)
    }

    pub(crate) fn read_dir(&self, number: u32) -> Result<Vec<DirectoryEntry>, FsReadError> {
        let dir = self.inode(number)?;
        let block_count = dir
            .size(inode_size_of(dir.as_view())?)?
            .div_ceil(self.block_size);
        let mut entries = Vec::new();
        for block_number in self.data_blocks(dir.as_view(), block_count)? {
            let block = self.block_through(&self.directory_blocks, block_number)?;
            let mut at = 0;
            while at < self.block_size {
                let inode = block.u32(at + DIR_ENTRY_INODE)?;
                let record_len = usize::from(block.u16(at + DIR_ENTRY_RECORD_LEN)?);
                let name_len = usize::from(block.u8(at + DIR_ENTRY_NAME_LEN)?);
                if record_len < DIR_ENTRY_HEADER_SIZE + name_len
                    || !record_len.is_multiple_of(DIR_ENTRY_ALIGNMENT)
                    || at + record_len > self.block_size
                {
                    return Err(block.corrupt(Corruption::DirectoryEntryLength));
                }
                if inode != UNUSED_DIR_ENTRY_INODE {
                    let name = block.slice(at + DIR_ENTRY_HEADER_SIZE, name_len)?;
                    entries.push(DirectoryEntry {
                        name: name.to_vec(),
                        inode,
                    });
                }
                at += record_len;
            }
        }
        Ok(entries)
    }

    fn data_blocks(
        &self,
        inode: StructureBytes<'_>,
        count: usize,
    ) -> Result<Vec<u64>, FsReadError> {
        let flags = inode.u32(INODE_FLAGS)?;
        if flags & INODE_FLAG_INLINE_DATA != 0 {
            return Err(inode.unsupported(UnsupportedLayout::InlineDataDirectory));
        }
        let mut blocks = Vec::new();
        if flags & INODE_FLAG_EXTENTS == 0 {
            let map = inode.within(INODE_BLOCK_MAP, INODE_BLOCK_MAP_LEN)?;
            self.block_map_blocks(map, count, &mut blocks)?;
        } else {
            blocks.extend(
                self.read_extents(inode)?
                    .leaves
                    .iter()
                    .flat_map(|extent| extent.start..extent.start + u64::from(extent.len))
                    .take(count),
            );
        }
        Ok(blocks)
    }

    pub(crate) fn stored_file(&self, number: u32) -> Result<StoredFile, FsReadError> {
        let inode_at = self.inode_at(number)?;
        let inode = self.inode_table.read(inode_at, self.inode_size)?;
        let inode = inode.as_view();
        Ok(StoredFile {
            size: inode_size_of(inode)?,
            runs: self.file_map(inode_at, inode)?.runs,
        })
    }

    fn file_map(&self, inode_at: u64, inode: StructureBytes<'_>) -> Result<FileMap, FsReadError> {
        let size = inode_size_of(inode)?;
        let flags = inode.u32(INODE_FLAGS)?;
        if flags & INODE_FLAG_INLINE_DATA != 0 {
            return Ok(FileMap {
                runs: self.inline_runs(inode_at, inode, size)?,
                map_blocks: Vec::new(),
            });
        }
        if flags & INODE_FLAG_EXTENTS == 0 {
            return self.read_block_map(inode, size);
        }
        let tree = self.read_extents(inode)?;
        Ok(FileMap {
            runs: self.extent_runs(size, &tree.leaves)?,
            map_blocks: tree.node_blocks,
        })
    }

    /// The runs of a file of `size` bytes stored in `inode`: its first bytes in the block map of
    /// the inode, the rest in its `system.data` attribute.
    fn inline_runs(
        &self,
        inode_at: u64,
        inode: StructureBytes<'_>,
        size: u64,
    ) -> Result<Vec<StoredRun>, FsReadError> {
        if size == 0 {
            return Ok(Vec::new());
        }
        let in_block_map = size.min(to_len(INODE_BLOCK_MAP_LEN));
        let mut runs = vec![StoredRun {
            file_offset: 0,
            len: in_block_map,
            image_offset: self.image.add(inode_at, to_len(INODE_BLOCK_MAP))?,
            coding: RunCoding::Plain,
        }];
        let tail_len = size - in_block_map;
        if tail_len > 0 {
            let tail_at = self
                .inline_data_tail(inode)?
                .filter(|&(_, stored_len)| to_len(stored_len) >= tail_len)
                .map(|(tail_at, _)| tail_at)
                .ok_or_else(|| inode.corrupt(Corruption::InlineFileLargerThanInode { size }))?;
            runs.push(StoredRun {
                file_offset: in_block_map,
                len: tail_len,
                image_offset: self.image.add(inode_at, to_len(tail_at))?,
                coding: RunCoding::Plain,
            });
        }
        Ok(runs)
    }

    fn read_block_map(&self, inode: StructureBytes<'_>, size: u64) -> Result<FileMap, FsReadError> {
        let map = inode.within(INODE_BLOCK_MAP, INODE_BLOCK_MAP_LEN)?;
        let mut file = FileMap {
            runs: Vec::new(),
            map_blocks: Vec::new(),
        };
        for slot in 0..BLOCK_MAP_DIRECT_SLOTS {
            let block = map.u32(slot * BLOCK_MAP_SLOT_SIZE)?;
            self.map_block_map_entry(block, 0, to_len(slot), size, &mut file)?;
        }
        let mut first_block = to_len(BLOCK_MAP_DIRECT_SLOTS);
        for (levels, slot) in (1..).zip(BLOCK_MAP_DIRECT_SLOTS..BLOCK_MAP_SLOTS) {
            let block = map.u32(slot * BLOCK_MAP_SLOT_SIZE)?;
            self.map_block_map_entry(block, levels, first_block, size, &mut file)?;
            first_block += self.blocks_under_entry(levels);
        }
        Ok(file)
    }

    /// The number of file blocks that a block map entry maps through `levels` levels of indirect
    /// blocks.
    fn blocks_under_entry(&self, levels: u32) -> u64 {
        to_len(self.block_size / BLOCK_MAP_SLOT_SIZE).pow(levels)
    }

    /// Adds the runs of the file blocks from `first_block` on that the block map entry `block`
    /// maps through `levels` levels of indirect blocks, and those indirect blocks. An entry of 0
    /// maps a hole.
    fn map_block_map_entry(
        &self,
        block: u32,
        levels: u32,
        first_block: u64,
        size: u64,
        out: &mut FileMap,
    ) -> Result<(), FsReadError> {
        let block_size = to_len(self.block_size);
        let file_offset = first_block * block_size;
        if block == 0 || file_offset >= size {
            return Ok(());
        }
        let block = u64::from(block);
        let Some(child_levels) = levels.checked_sub(1) else {
            out.runs.push(StoredRun {
                file_offset,
                len: block_size.min(size - file_offset),
                image_offset: self.image.locate(0, block, self.block_size)?,
                coding: RunCoding::Plain,
            });
            return Ok(());
        };
        out.map_blocks.push(block);
        let table = self.block_through(&self.directory_blocks, block)?;
        let blocks_under_child = self.blocks_under_entry(child_levels);
        for n in 0..self.block_size / BLOCK_MAP_SLOT_SIZE {
            self.map_block_map_entry(
                table.u32(n * BLOCK_MAP_SLOT_SIZE)?,
                child_levels,
                first_block + to_len(n) * blocks_under_child,
                size,
                out,
            )?;
        }
        Ok(())
    }

    pub(crate) fn data_ranges(&self, number: u32) -> Result<Vec<Range<u64>>, FsReadError> {
        let inode_at = self.inode_at(number)?;
        let inode = self.inode_table.read(inode_at, self.inode_size)?;
        let inode = inode.as_view();
        let flags = inode.u32(INODE_FLAGS)?;
        if flags & INODE_FLAG_INLINE_DATA != 0 {
            let start = self.image.add(inode_at, to_len(INODE_BLOCK_MAP))?;
            let inline = start..self.image.add(start, to_len(INODE_BLOCK_MAP_LEN))?;
            return Ok(vec![inline]);
        }
        if flags & INODE_FLAG_EXTENTS != 0 {
            return Ok(self
                .extent_runs(inode_size_of(inode)?, &self.read_extents(inode)?.leaves)?
                .iter()
                .map(StoredRun::image_range)
                .collect());
        }
        let block_size = to_len(self.block_size);
        let count = clamp_len(inode_size_of(inode)?.div_ceil(block_size), usize::MAX);
        self.data_blocks(inode, count)?
            .into_iter()
            .map(|block| self.block_range(block))
            .collect()
    }

    pub(crate) fn span(&self, number: u32) -> Result<RangeInclusive<u64>, FsReadError> {
        let inode_at = self.inode_at(number)?;
        let inode_bytes = inode_at..self.image.add(inode_at, to_len(self.inode_size))?;
        let inode = self.inode_table.read(inode_at, self.inode_size)?;
        let file = self.file_map(inode_at, inode.as_view())?;
        let map_blocks = file
            .map_blocks
            .iter()
            .map(|&block| self.block_range(block))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(span_of(
            inode_bytes,
            map_blocks
                .into_iter()
                .chain(file.runs.iter().map(StoredRun::image_range)),
        ))
    }

    fn block_range(&self, block: u64) -> Result<Range<u64>, FsReadError> {
        let start = self.image.locate(0, block, self.block_size)?;
        Ok(start..self.image.add(start, to_len(self.block_size))?)
    }

    /// The number of an inode of the image, `None` when `inode` is outside the inode numbers of
    /// the image.
    pub(crate) fn inode_number(&self, inode: InodeNumber) -> Option<u32> {
        u32::try_from(inode.get())
            .ok()
            .filter(|number| (1..=self.inodes_count).contains(number))
    }

    /// The mode of inode `number`, `None` when the inode is free: no directory entry links to it.
    pub(crate) fn mode_in_use(&self, number: u32) -> Result<Option<u16>, FsReadError> {
        let inode = self.inode(number)?;
        let mode = inode.u16(INODE_MODE)?;
        Ok((inode.u16(INODE_LINKS_COUNT)? != 0).then_some(mode))
    }

    fn extent_runs(&self, size: u64, extents: &[Extent]) -> Result<Vec<StoredRun>, FsReadError> {
        let block_size = to_len(self.block_size);
        let mut runs = Vec::new();
        for extent in extents {
            let file_offset = u64::from(extent.logical) * block_size;
            if !extent.initialized || file_offset >= size {
                continue;
            }
            runs.push(StoredRun {
                file_offset,
                len: (u64::from(extent.len) * block_size).min(size - file_offset),
                image_offset: self.image.locate(0, extent.start, self.block_size)?,
                coding: RunCoding::Plain,
            });
        }
        Ok(runs)
    }

    pub(crate) fn data_start(&self, number: u32) -> Result<Option<DataStart>, FsReadError> {
        let inode_at = self.inode_at(number)?;
        let inode = self.inode_table.read(inode_at, self.inode_size)?;
        let inode = inode.as_view();
        if inode_size_of(inode)? == 0 {
            return Ok(None);
        }
        let image_offset = if inode.u32(INODE_FLAGS)? & INODE_FLAG_INLINE_DATA != 0 {
            Some(self.image.add(inode_at, to_len(INODE_BLOCK_MAP))?)
        } else {
            self.data_blocks(inode, 1)?
                .first()
                .map(|&block| self.image.locate(0, block, self.block_size))
                .transpose()?
        };
        Ok(image_offset.map(|image_offset| DataStart { image_offset }))
    }

    fn read_extents(&self, inode: StructureBytes<'_>) -> Result<ExtentTree, FsReadError> {
        let map = inode.within(INODE_BLOCK_MAP, INODE_BLOCK_MAP_LEN)?;
        let depth = map.u16(EXTENT_HEADER_DEPTH)?;
        if depth > MAX_EXTENT_DEPTH {
            return Err(map.corrupt(Corruption::ExtentTreeDepth { depth }));
        }
        let mut tree = ExtentTree {
            leaves: Vec::new(),
            node_blocks: Vec::new(),
        };
        self.collect_extents(map, depth, &mut tree)?;
        Ok(tree)
    }

    fn collect_extents(
        &self,
        node: StructureBytes<'_>,
        depth: u16,
        out: &mut ExtentTree,
    ) -> Result<(), FsReadError> {
        if node.u16(EXTENT_HEADER_MAGIC)? != EXTENT_MAGIC || node.u16(EXTENT_HEADER_DEPTH)? != depth
        {
            return Err(node.corrupt(Corruption::ExtentNodeHeader));
        }
        for n in 0..node.u16(EXTENT_HEADER_ENTRIES)? {
            let at = EXTENT_HEADER_SIZE + usize::from(n) * EXTENT_SIZE;
            let entry = node.within(at, EXTENT_SIZE)?;
            if let Some(child_depth) = depth.checked_sub(1) {
                let child = u64::from(entry.u32(EXTENT_INDEX_LEAF_LOW)?)
                    | (u64::from(entry.u16(EXTENT_INDEX_LEAF_HIGH)?) << 32);
                let node = self.block_through(&self.directory_blocks, child)?;
                out.node_blocks.push(child);
                self.collect_extents(node.as_view(), child_depth, out)?;
            } else {
                let stored_len = entry.u16(EXTENT_LEAF_LEN)?;
                let initialized = stored_len <= EXTENT_UNINITIALIZED_LEN;
                out.leaves.push(Extent {
                    logical: entry.u32(EXTENT_LEAF_BLOCK)?,
                    start: u64::from(entry.u32(EXTENT_LEAF_START_LOW)?)
                        | (u64::from(entry.u16(EXTENT_LEAF_START_HIGH)?) << 32),
                    len: if initialized {
                        stored_len
                    } else {
                        stored_len - EXTENT_UNINITIALIZED_LEN
                    },
                    initialized,
                });
            }
        }
        Ok(())
    }

    fn block_map_blocks(
        &self,
        map: StructureBytes<'_>,
        count: usize,
        out: &mut Vec<u64>,
    ) -> Result<(), FsReadError> {
        for slot in 0..BLOCK_MAP_DIRECT_SLOTS {
            let block = map.u32(slot * BLOCK_MAP_SLOT_SIZE)?;
            if block != 0 && out.len() < count {
                out.push(u64::from(block));
            }
        }
        for slot in BLOCK_MAP_DIRECT_SLOTS..BLOCK_MAP_SLOTS {
            let block = map.u32(slot * BLOCK_MAP_SLOT_SIZE)?;
            if block != 0 {
                let levels = slot - BLOCK_MAP_DIRECT_SLOTS + 1;
                self.indirect_blocks(block, levels, count, out)?;
            }
        }
        Ok(())
    }

    fn indirect_blocks(
        &self,
        block: u32,
        levels: usize,
        count: usize,
        out: &mut Vec<u64>,
    ) -> Result<(), FsReadError> {
        let table = self.block_through(&self.directory_blocks, u64::from(block))?;
        for n in 0..self.block_size / BLOCK_MAP_SLOT_SIZE {
            if out.len() >= count {
                break;
            }
            let entry = table.u32(n * BLOCK_MAP_SLOT_SIZE)?;
            if entry == 0 {
                continue;
            }
            if levels > 1 {
                self.indirect_blocks(entry, levels - 1, count, out)?;
            } else {
                out.push(u64::from(entry));
            }
        }
        Ok(())
    }
}
