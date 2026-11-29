use std::ops::Range;

use byte_io::usize_from_u16;

use super::support::{
    CAPABILITY_NAME, CND_GID, CND_LABEL, CND_UID, ROOT_LABEL, SELINUX_NAME, SHELL_GID,
    XATTR_INDEX_SECURITY, cnd_capabilities, put, put_u16, put_u32, to_u16, to_u32,
};

const SUPERBLOCK_AT: usize = 1024;
const SB_INODES_COUNT: usize = 0x00;
const SB_BLOCKS_COUNT: usize = 0x04;
const SB_FIRST_DATA_BLOCK: usize = 0x14;
const SB_LOG_BLOCK_SIZE: usize = 0x18;
const SB_BLOCKS_PER_GROUP: usize = 0x20;
const SB_INODES_PER_GROUP: usize = 0x28;
const SB_MAGIC: usize = 0x38;
const SB_REV_LEVEL: usize = 0x4C;
const SB_FIRST_INODE: usize = 0x54;
const SB_INODE_SIZE: usize = 0x58;
const SB_FEATURE_INCOMPAT: usize = 0x60;
const SB_DESC_SIZE: usize = 0xFE;
const MAGIC: u16 = 0xEF53;
const REV_LEVEL_DYNAMIC: u32 = 1;
const FIRST_INODE: u32 = 11;
const INCOMPAT_FILETYPE: u32 = 0x2;
pub const INCOMPAT_META_BG: u32 = 0x10;
const INCOMPAT_EXTENTS: u32 = 0x40;
const INCOMPAT_64BIT: u32 = 0x80;
const BASE_BLOCK_SIZE: usize = 1024;

const MIN_DESCRIPTOR_SIZE: usize = 32;
const GD_INODE_TABLE_LOW: usize = 0x08;

const BASE_INODE_SIZE: usize = 128;
const INODE_MODE: usize = 0x00;
const INODE_UID_LOW: usize = 0x02;
const INODE_SIZE_LOW: usize = 0x04;
const INODE_GID_LOW: usize = 0x18;
const INODE_LINKS: usize = 0x1A;
const INODE_FLAGS: usize = 0x20;
pub const INODE_BLOCK_MAP: usize = 0x28;
const INODE_BLOCK_MAP_LEN: usize = 60;
const INODE_FILE_ACL_LOW: usize = 0x68;
const INODE_UID_HIGH: usize = 0x78;
const INODE_GID_HIGH: usize = 0x7A;
pub const INODE_EXTRA_ISIZE: usize = 0x80;
const EXTRA_ISIZE: u16 = 32;
const INODE_FLAG_EXTENTS: u32 = 0x8_0000;
pub const INODE_FLAG_INLINE_DATA: u32 = 0x1000_0000;

const XATTR_MAGIC: u32 = 0xEA02_0000;
pub const XATTR_MAGIC_AT: usize = 0;
const XATTR_MAGIC_SIZE: usize = 4;
const XATTR_BLOCK_REFCOUNT: usize = 4;
const XATTR_BLOCK_BLOCKS: usize = 8;
const XATTR_BLOCK_HEADER_SIZE: usize = 32;
const XATTR_ENTRY_NAME_LEN: usize = 0x00;
pub const XATTR_ENTRY_INDEX: usize = 0x01;
const XATTR_ENTRY_VALUE_OFFSET: usize = 0x02;
pub const XATTR_ENTRY_VALUE_INODE: usize = 0x04;
const XATTR_ENTRY_VALUE_SIZE: usize = 0x08;
const XATTR_ENTRY_HEADER_SIZE: usize = 16;
const BODY_XATTR_AT: usize = BASE_INODE_SIZE + usize_from_u16(EXTRA_ISIZE);
pub const BODY_XATTR_ENTRIES_AT: usize = BODY_XATTR_AT + XATTR_MAGIC_SIZE;
const ALIGNMENT: usize = 4;

const EXTENT_MAGIC: u16 = 0xF30A;
pub const EXTENT_HEADER_MAGIC: usize = 0x00;
const EXTENT_HEADER_ENTRIES: usize = 0x02;
const EXTENT_HEADER_MAX: usize = 0x04;
pub const EXTENT_HEADER_DEPTH: usize = 0x06;
const EXTENT_HEADER_SIZE: usize = 12;
const EXTENT_SIZE: usize = 12;
const EXTENT_INDEX_LEAF_LOW: usize = 0x04;
const EXTENT_LEAF_BLOCK: usize = 0x00;
const EXTENT_LEAF_LEN: usize = 0x04;
const EXTENT_LEAF_START_LOW: usize = 0x08;
const EXTENT_UNINITIALIZED_LEN: u16 = 32768;
const BLOCK_MAP_SLOT_SIZE: usize = 4;
const BLOCK_MAP_DIRECT_SLOTS: usize = 12;

pub const DIR_ENTRY_INODE: usize = 0x00;
pub const DIR_ENTRY_RECORD_LEN: usize = 0x04;
const DIR_ENTRY_NAME_LEN: usize = 0x06;
const DIR_ENTRY_FILE_TYPE: usize = 0x07;
const DIR_ENTRY_HEADER_SIZE: usize = 8;

pub const FILE_TYPE_REGULAR: u8 = 1;
pub const FILE_TYPE_DIRECTORY: u8 = 2;
pub const FILE_TYPE_SYMLINK: u8 = 7;
const FILE_TYPE_FIFO: u8 = 5;

pub const MODE_DIRECTORY: u16 = 0o040_000;
const MODE_REGULAR: u16 = 0o100_000;
const MODE_SYMLINK: u16 = 0o120_000;
const MODE_FIFO: u16 = 0o010_000;

const INODES_PER_GROUP: usize = 16;
pub const ROOT_INODE: u32 = 2;
const XATTR_INDEX_SYSTEM: u8 = 7;
const INLINE_DATA_XATTR_NAME: &str = "data";

#[derive(Clone, Copy)]
pub struct Ext4Layout {
    pub blocks: usize,
    pub block_size: usize,
    pub inode_size: usize,
    pub descriptor_size: usize,
    pub groups: usize,
}

impl Ext4Layout {
    pub const DEFAULT: Self = Self {
        blocks: 64,
        block_size: 4096,
        inode_size: 256,
        descriptor_size: 32,
        groups: 1,
    };
    pub const COMPACT: Self = Self {
        blocks: 64,
        block_size: 1024,
        inode_size: 128,
        descriptor_size: 64,
        groups: 2,
    };

    const fn first_data_block(self) -> usize {
        if self.block_size == BASE_BLOCK_SIZE {
            1
        } else {
            0
        }
    }

    const fn descriptors_block(self) -> usize {
        self.first_data_block() + 1
    }

    const fn inode_table_blocks(self) -> usize {
        (INODES_PER_GROUP * self.inode_size).div_ceil(self.block_size)
    }

    const fn inode_table_block(self, group: usize) -> usize {
        self.descriptors_block() + 1 + group * self.inode_table_blocks()
    }

    const fn first_free_block(self) -> usize {
        self.inode_table_block(self.groups)
    }
}

type XattrSpec<'a> = (u8, &'a str, &'a [u8]);

pub struct Ext4Inode<'a> {
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub size: usize,
    pub flags: u32,
    pub block_map: Vec<u8>,
    pub file_acl: usize,
    pub body_xattrs: &'a [XattrSpec<'a>],
}

impl Ext4Inode<'_> {
    pub fn new(mode: u16, size: usize, flags: u32, block_map: Vec<u8>) -> Self {
        Self {
            mode,
            uid: 0,
            gid: SHELL_GID,
            size,
            flags,
            block_map,
            file_acl: 0,
            body_xattrs: &[],
        }
    }
}

pub struct Ext4Image {
    pub layout: Ext4Layout,
    pub bytes: Vec<u8>,
    next_block: usize,
}

impl Ext4Image {
    pub fn new(layout: Ext4Layout) -> Self {
        let mut image = Self {
            layout,
            bytes: vec![0; layout.blocks * layout.block_size],
            next_block: layout.first_free_block(),
        };
        image.write_superblock();
        image.write_descriptors();
        image
    }

    fn write_superblock(&mut self) {
        let layout = self.layout;
        let inodes_count = self.inode_count();
        let blocks_per_group = (layout.blocks - layout.first_data_block()).div_ceil(layout.groups);
        let superblock = &mut self.bytes[SUPERBLOCK_AT..];
        put_u32(superblock, SB_INODES_COUNT, inodes_count);
        put_u32(superblock, SB_BLOCKS_COUNT, to_u32(layout.blocks));
        put_u32(
            superblock,
            SB_FIRST_DATA_BLOCK,
            to_u32(layout.first_data_block()),
        );
        put_u32(
            superblock,
            SB_LOG_BLOCK_SIZE,
            (layout.block_size / BASE_BLOCK_SIZE).trailing_zeros(),
        );
        put_u32(superblock, SB_BLOCKS_PER_GROUP, to_u32(blocks_per_group));
        put_u32(superblock, SB_INODES_PER_GROUP, to_u32(INODES_PER_GROUP));
        put_u16(superblock, SB_MAGIC, MAGIC);
        put_u32(superblock, SB_REV_LEVEL, REV_LEVEL_DYNAMIC);
        put_u32(superblock, SB_FIRST_INODE, FIRST_INODE);
        put_u16(superblock, SB_INODE_SIZE, to_u16(layout.inode_size));
        let mut incompat = INCOMPAT_FILETYPE | INCOMPAT_EXTENTS;
        if layout.descriptor_size > MIN_DESCRIPTOR_SIZE {
            incompat |= INCOMPAT_64BIT;
            put_u16(superblock, SB_DESC_SIZE, to_u16(layout.descriptor_size));
        }
        put_u32(superblock, SB_FEATURE_INCOMPAT, incompat);
    }

    pub fn add_incompat_feature(&mut self, feature: u32) {
        let at = SUPERBLOCK_AT + SB_FEATURE_INCOMPAT;
        let features = u32::from_le_bytes(self.bytes[at..at + 4].try_into().unwrap());
        put_u32(&mut self.bytes, at, features | feature);
    }

    pub fn add_inode_flag(&mut self, number: u32, flag: u32) {
        let at = self.inode_offset(number) + INODE_FLAGS;
        let flags = u32::from_le_bytes(self.bytes[at..at + 4].try_into().unwrap());
        put_u32(&mut self.bytes, at, flags | flag);
    }

    pub fn set_links_count(&mut self, number: u32, count: u16) {
        let at = self.inode_offset(number) + INODE_LINKS;
        put_u16(&mut self.bytes, at, count);
    }

    pub fn set_attribute_block(&mut self, number: u32, block: usize) {
        let at = self.inode_offset(number) + INODE_FILE_ACL_LOW;
        put_u32(&mut self.bytes, at, to_u32(block));
    }

    pub fn inode_count(&self) -> u32 {
        to_u32(self.layout.groups * INODES_PER_GROUP)
    }

    fn write_descriptors(&mut self) {
        let layout = self.layout;
        let table_at = layout.descriptors_block() * layout.block_size;
        for group in 0..layout.groups {
            let at = table_at + group * layout.descriptor_size;
            put_u32(
                &mut self.bytes,
                at + GD_INODE_TABLE_LOW,
                to_u32(layout.inode_table_block(group)),
            );
        }
    }

    pub fn allocate_block(&mut self) -> usize {
        let block = self.next_block;
        assert!(
            block < self.layout.blocks,
            "the image has no free block left"
        );
        self.next_block += 1;
        block
    }

    pub fn block_offset(&self, block: usize) -> usize {
        block * self.layout.block_size
    }

    pub fn write_block(&mut self, block: usize, bytes: &[u8]) {
        let at = self.block_offset(block);
        put(&mut self.bytes, at, bytes);
    }

    pub fn inode_offset(&self, number: u32) -> usize {
        let index = usize::try_from(number - 1).unwrap();
        let layout = self.layout;
        layout.inode_table_block(index / INODES_PER_GROUP) * layout.block_size
            + (index % INODES_PER_GROUP) * layout.inode_size
    }

    pub fn write_inode(&mut self, number: u32, inode: &Ext4Inode<'_>) {
        let at = self.inode_offset(number);
        let inode_size = self.layout.inode_size;
        let bytes = &mut self.bytes[at..at + inode_size];
        put_u16(bytes, INODE_MODE, inode.mode);
        put_u16(bytes, INODE_UID_LOW, low_half(inode.uid));
        put_u32(bytes, INODE_SIZE_LOW, to_u32(inode.size));
        put_u16(bytes, INODE_GID_LOW, low_half(inode.gid));
        put_u16(bytes, INODE_LINKS, 1);
        put_u32(bytes, INODE_FLAGS, inode.flags);
        put(bytes, INODE_BLOCK_MAP, &inode.block_map);
        put_u32(bytes, INODE_FILE_ACL_LOW, to_u32(inode.file_acl));
        put_u16(bytes, INODE_UID_HIGH, high_half(inode.uid));
        put_u16(bytes, INODE_GID_HIGH, high_half(inode.gid));
        if inode_size > BASE_INODE_SIZE {
            put_u16(bytes, INODE_EXTRA_ISIZE, EXTRA_ISIZE);
            if !inode.body_xattrs.is_empty() {
                put_u32(bytes, BODY_XATTR_AT, XATTR_MAGIC);
                write_xattr_entries(&mut bytes[BODY_XATTR_ENTRIES_AT..], 0, inode.body_xattrs);
            }
        } else {
            assert!(
                inode.body_xattrs.is_empty(),
                "an inode of 128 bytes has no room for attributes"
            );
        }
    }

    pub fn write_xattr_block(&mut self, block: usize, entries: &[XattrSpec<'_>]) {
        let at = self.block_offset(block);
        let block_size = self.layout.block_size;
        let bytes = &mut self.bytes[at..at + block_size];
        put_u32(bytes, XATTR_MAGIC_AT, XATTR_MAGIC);
        put_u32(bytes, XATTR_BLOCK_REFCOUNT, 1);
        put_u32(bytes, XATTR_BLOCK_BLOCKS, 1);
        write_xattr_entries(bytes, XATTR_BLOCK_HEADER_SIZE, entries);
    }

    pub fn xattr_block_value_offset(&self, block: usize, value_len: usize) -> usize {
        self.block_offset(block + 1) - value_len.next_multiple_of(ALIGNMENT)
    }

    pub fn write_dir_block(&mut self, block: usize, entries: &[(u32, u8, &str)]) {
        let bytes = dir_block(self.layout.block_size, entries);
        self.write_block(block, &bytes);
    }

    pub fn write_empty_dir_block(&mut self, block: usize) {
        self.write_dir_block(block, &[]);
    }

    pub fn write_extent_leaf_block(&mut self, block: usize, start: usize, len: u16) {
        let mut node = vec![0; self.layout.block_size];
        write_extent_header(&mut node, 0);
        write_extent_leaf(&mut node, len, start);
        self.write_block(block, &node);
    }

    pub fn write_block_table(&mut self, block: usize, numbers: &[usize]) {
        let mut table = vec![0; self.layout.block_size];
        for (slot, number) in numbers.iter().enumerate() {
            put_u32(&mut table, slot * BLOCK_MAP_SLOT_SIZE, to_u32(*number));
        }
        self.write_block(block, &table);
    }
}

fn low_half(value: u32) -> u16 {
    u16::try_from(value & 0xFFFF).unwrap()
}

fn high_half(value: u32) -> u16 {
    u16::try_from(value >> 16).unwrap()
}

fn write_xattr_entries(region: &mut [u8], entries_at: usize, entries: &[XattrSpec<'_>]) {
    let mut at = entries_at;
    let mut value_at = region.len();
    for &(index, name, value) in entries {
        value_at -= value.len().next_multiple_of(ALIGNMENT);
        region[at + XATTR_ENTRY_NAME_LEN] = u8::try_from(name.len()).unwrap();
        region[at + XATTR_ENTRY_INDEX] = index;
        put_u16(region, at + XATTR_ENTRY_VALUE_OFFSET, to_u16(value_at));
        put_u32(region, at + XATTR_ENTRY_VALUE_SIZE, to_u32(value.len()));
        put(region, at + XATTR_ENTRY_HEADER_SIZE, name.as_bytes());
        put(region, value_at, value);
        at += (XATTR_ENTRY_HEADER_SIZE + name.len()).next_multiple_of(ALIGNMENT);
    }
}

pub fn block_map(direct: &[usize], single_indirect: usize) -> Vec<u8> {
    assert!(direct.len() <= BLOCK_MAP_DIRECT_SLOTS);
    let mut map = vec![0; INODE_BLOCK_MAP_LEN];
    for (slot, block) in direct.iter().enumerate() {
        put_u32(&mut map, slot * BLOCK_MAP_SLOT_SIZE, to_u32(*block));
    }
    put_u32(
        &mut map,
        BLOCK_MAP_DIRECT_SLOTS * BLOCK_MAP_SLOT_SIZE,
        to_u32(single_indirect),
    );
    map
}

fn write_extent_header(node: &mut [u8], depth: u16) {
    put_u16(node, EXTENT_HEADER_MAGIC, EXTENT_MAGIC);
    put_u16(node, EXTENT_HEADER_ENTRIES, 1);
    put_u16(
        node,
        EXTENT_HEADER_MAX,
        to_u16((node.len() - EXTENT_HEADER_SIZE) / EXTENT_SIZE),
    );
    put_u16(node, EXTENT_HEADER_DEPTH, depth);
}

fn write_extent_leaf(node: &mut [u8], len: u16, start: usize) {
    put_u16(node, EXTENT_HEADER_SIZE + EXTENT_LEAF_LEN, len);
    put_u32(
        node,
        EXTENT_HEADER_SIZE + EXTENT_LEAF_START_LOW,
        to_u32(start),
    );
}

pub fn extent_map(start: usize, len: u16) -> Vec<u8> {
    let mut map = vec![0; INODE_BLOCK_MAP_LEN];
    write_extent_header(&mut map, 0);
    write_extent_leaf(&mut map, len, start);
    map
}

pub fn extent_index_map(child_block: usize) -> Vec<u8> {
    let mut map = vec![0; INODE_BLOCK_MAP_LEN];
    write_extent_header(&mut map, 1);
    put_u32(
        &mut map,
        EXTENT_HEADER_SIZE + EXTENT_INDEX_LEAF_LOW,
        to_u32(child_block),
    );
    map
}

fn dir_entry_len(name: &str) -> usize {
    (DIR_ENTRY_HEADER_SIZE + name.len()).next_multiple_of(ALIGNMENT)
}

fn dir_block(block_size: usize, entries: &[(u32, u8, &str)]) -> Vec<u8> {
    let mut block = vec![0; block_size];
    let mut at = 0;
    for (n, &(inode, file_type, name)) in entries.iter().enumerate() {
        let record_len = if n + 1 == entries.len() {
            block_size - at
        } else {
            dir_entry_len(name)
        };
        put_u32(&mut block, at + DIR_ENTRY_INODE, inode);
        put_u16(&mut block, at + DIR_ENTRY_RECORD_LEN, to_u16(record_len));
        block[at + DIR_ENTRY_NAME_LEN] = u8::try_from(name.len()).unwrap();
        block[at + DIR_ENTRY_FILE_TYPE] = file_type;
        put(&mut block, at + DIR_ENTRY_HEADER_SIZE, name.as_bytes());
        at += record_len;
    }
    if entries.is_empty() {
        put_u16(&mut block, DIR_ENTRY_RECORD_LEN, to_u16(block_size));
    }
    block
}

fn with_nul(label: &str) -> Vec<u8> {
    let mut value = label.as_bytes().to_vec();
    value.push(0);
    value
}

pub const BIN_INODE: u32 = 12;
const CND_INODE: u32 = 13;
pub const LINK_INODE: u32 = 14;
pub const FIFO_INODE: u32 = 15;
pub const ROOT_DIR_BLOCK: usize = 3;
pub const BIN_DIR_BLOCK: usize = 4;
const FILE_BLOCK: usize = 5;
pub const XATTR_BLOCK: usize = 6;
pub const CND_CONTENT: &[u8] = b"hello ext4";
pub const LINK_TARGET: &str = "/vendor/bin/cnd";

pub fn synthetic_ext4() -> Ext4Image {
    let mut image = Ext4Image::new(Ext4Layout::DEFAULT);
    let root_label = with_nul(ROOT_LABEL);
    let root_xattrs: [XattrSpec<'_>; 1] =
        [(XATTR_INDEX_SECURITY, SELINUX_NAME, root_label.as_slice())];
    let cnd_label = with_nul(CND_LABEL);
    let cnd_xattrs: [XattrSpec<'_>; 1] =
        [(XATTR_INDEX_SECURITY, SELINUX_NAME, cnd_label.as_slice())];

    image.write_inode(
        ROOT_INODE,
        &Ext4Inode {
            body_xattrs: &root_xattrs,
            ..Ext4Inode::new(
                MODE_DIRECTORY | 0o755,
                image.layout.block_size,
                0,
                block_map(&[ROOT_DIR_BLOCK], 0),
            )
        },
    );
    image.write_inode(
        BIN_INODE,
        &Ext4Inode {
            body_xattrs: &root_xattrs,
            ..Ext4Inode::new(
                MODE_DIRECTORY | 0o751,
                image.layout.block_size,
                INODE_FLAG_EXTENTS,
                extent_map(BIN_DIR_BLOCK, 1),
            )
        },
    );
    image.write_inode(
        CND_INODE,
        &Ext4Inode {
            uid: CND_UID,
            gid: CND_GID,
            file_acl: XATTR_BLOCK,
            body_xattrs: &cnd_xattrs,
            ..Ext4Inode::new(
                MODE_REGULAR | 0o755,
                CND_CONTENT.len(),
                INODE_FLAG_EXTENTS,
                extent_map(FILE_BLOCK, 1),
            )
        },
    );
    let mut link_target = vec![0; INODE_BLOCK_MAP_LEN];
    put(&mut link_target, 0, LINK_TARGET.as_bytes());
    image.write_inode(
        LINK_INODE,
        &Ext4Inode::new(MODE_SYMLINK | 0o755, LINK_TARGET.len(), 0, link_target),
    );
    image.write_inode(
        FIFO_INODE,
        &Ext4Inode {
            gid: 0,
            ..Ext4Inode::new(MODE_FIFO | 0o644, 0, 0, vec![0; INODE_BLOCK_MAP_LEN])
        },
    );

    image.write_xattr_block(
        XATTR_BLOCK,
        &[(
            XATTR_INDEX_SECURITY,
            CAPABILITY_NAME,
            cnd_capabilities().to_xattr_value().as_slice(),
        )],
    );
    image.write_dir_block(
        ROOT_DIR_BLOCK,
        &[
            (ROOT_INODE, FILE_TYPE_DIRECTORY, "."),
            (ROOT_INODE, FILE_TYPE_DIRECTORY, ".."),
            (BIN_INODE, FILE_TYPE_DIRECTORY, "bin"),
            (LINK_INODE, FILE_TYPE_SYMLINK, "link"),
            (FIFO_INODE, FILE_TYPE_FIFO, "fifo"),
        ],
    );
    image.write_dir_block(BIN_DIR_BLOCK, &BIN_DIR_ENTRIES);
    image.write_block(FILE_BLOCK, CND_CONTENT);
    image
}

const BIN_DIR_ENTRIES: [(u32, u8, &str); 3] = [
    (BIN_INODE, FILE_TYPE_DIRECTORY, "."),
    (ROOT_INODE, FILE_TYPE_DIRECTORY, ".."),
    (CND_INODE, FILE_TYPE_REGULAR, "cnd"),
];

pub fn cnd_entry_offset(image: &Ext4Image) -> usize {
    image.block_offset(BIN_DIR_BLOCK) + dir_entry_len(".") + dir_entry_len("..")
}

const WIDE_FIRST_INODE: u32 = 13;
const WIDE_PRE_INODE: u32 = 14;
const WIDE_ITEM_INODE: u32 = 15;
const WIDE_DIR_INODE: u32 = 12;
pub const WIDE_LAST_INODE: u32 = 17;
pub const WIDE_FIRST_CONTENT: &[u8] = b"first";
pub const WIDE_ITEM_CONTENT: &[u8] = b"item";
pub const WIDE_LAST_CONTENT: &[u8] = b"last";

pub fn wide_ext4() -> Ext4Image {
    let mut image = Ext4Image::new(Ext4Layout::COMPACT);
    let block_size = image.layout.block_size;
    let directory =
        |flags, block_map| Ext4Inode::new(MODE_DIRECTORY | 0o755, block_size, flags, block_map);

    let root_leaf = image.allocate_block();
    let root_dir = image.allocate_block();
    image.write_extent_leaf_block(root_leaf, root_dir, 1);
    image.write_inode(
        ROOT_INODE,
        &directory(INODE_FLAG_EXTENTS, extent_index_map(root_leaf)),
    );
    image.write_dir_block(
        root_dir,
        &[
            (ROOT_INODE, FILE_TYPE_DIRECTORY, "."),
            (ROOT_INODE, FILE_TYPE_DIRECTORY, ".."),
            (WIDE_DIR_INODE, FILE_TYPE_DIRECTORY, "wide"),
            (WIDE_PRE_INODE, FILE_TYPE_DIRECTORY, "pre"),
        ],
    );

    let pre_dir = image.allocate_block();
    image.write_inode(
        WIDE_PRE_INODE,
        &directory(
            INODE_FLAG_EXTENTS,
            extent_map(pre_dir, 1 + EXTENT_UNINITIALIZED_LEN),
        ),
    );
    image.write_dir_block(
        pre_dir,
        &[
            (WIDE_PRE_INODE, FILE_TYPE_DIRECTORY, "."),
            (ROOT_INODE, FILE_TYPE_DIRECTORY, ".."),
            (WIDE_ITEM_INODE, FILE_TYPE_REGULAR, "item"),
        ],
    );

    let direct: Vec<usize> = (0..BLOCK_MAP_DIRECT_SLOTS)
        .map(|_| image.allocate_block())
        .collect();
    let table = image.allocate_block();
    let last_dir = image.allocate_block();
    image.write_inode(
        WIDE_DIR_INODE,
        &Ext4Inode::new(
            MODE_DIRECTORY | 0o755,
            (BLOCK_MAP_DIRECT_SLOTS + 1) * block_size,
            0,
            block_map(&direct, table),
        ),
    );
    image.write_dir_block(
        direct[0],
        &[
            (WIDE_DIR_INODE, FILE_TYPE_DIRECTORY, "."),
            (ROOT_INODE, FILE_TYPE_DIRECTORY, ".."),
            (WIDE_FIRST_INODE, FILE_TYPE_REGULAR, "first"),
        ],
    );
    for &block in &direct[1..] {
        image.write_empty_dir_block(block);
    }
    image.write_block_table(table, &[last_dir]);
    image.write_dir_block(last_dir, &[(WIDE_LAST_INODE, FILE_TYPE_REGULAR, "last")]);

    write_wide_files(&mut image);
    image
}

fn write_wide_files(image: &mut Ext4Image) {
    let xattr_block = image.allocate_block();
    let label = with_nul(CND_LABEL);
    let capabilities = cnd_capabilities().to_xattr_value();
    image.write_xattr_block(
        xattr_block,
        &[
            (XATTR_INDEX_SECURITY, SELINUX_NAME, label.as_slice()),
            (
                XATTR_INDEX_SECURITY,
                CAPABILITY_NAME,
                capabilities.as_slice(),
            ),
        ],
    );
    let files = [
        (WIDE_FIRST_INODE, WIDE_FIRST_CONTENT, 0, SHELL_GID, 0o644, 0),
        (WIDE_ITEM_INODE, WIDE_ITEM_CONTENT, 0, SHELL_GID, 0o644, 0),
        (
            WIDE_LAST_INODE,
            WIDE_LAST_CONTENT,
            CND_UID,
            CND_GID,
            0o755,
            xattr_block,
        ),
    ];
    for (number, content, uid, gid, permissions, file_acl) in files {
        let block = image.allocate_block();
        image.write_block(block, content);
        image.write_inode(
            number,
            &Ext4Inode {
                uid,
                gid,
                file_acl,
                ..Ext4Inode::new(
                    MODE_REGULAR | permissions,
                    content.len(),
                    INODE_FLAG_EXTENTS,
                    extent_map(block, 1),
                )
            },
        );
    }
}

pub const FAR_APART_STRIDE_BLOCKS: usize = 128;
const FAR_APART_FILE_BLOCKS: usize = 96;
pub const FAR_APART_FILES: [(&str, u32, u8); 3] =
    [("a", 12, b'a'), ("b", 13, b'b'), ("c", 14, b'c')];

pub fn far_apart_content(byte: u8) -> Vec<u8> {
    vec![byte; FAR_APART_FILE_BLOCKS * Ext4Layout::DEFAULT.block_size]
}

pub fn far_apart_content_ranges() -> Vec<Range<usize>> {
    let block_size = Ext4Layout::DEFAULT.block_size;
    (1..=FAR_APART_FILES.len())
        .map(|n| {
            let start = FAR_APART_STRIDE_BLOCKS * n * block_size;
            start..start + FAR_APART_FILE_BLOCKS * block_size
        })
        .collect()
}

pub fn far_apart_ext4() -> Ext4Image {
    let layout = Ext4Layout {
        blocks: FAR_APART_STRIDE_BLOCKS * (FAR_APART_FILES.len() + 1),
        ..Ext4Layout::DEFAULT
    };
    let mut image = Ext4Image::new(layout);
    let root_dir = image.allocate_block();
    image.write_inode(
        ROOT_INODE,
        &Ext4Inode::new(
            MODE_DIRECTORY | 0o755,
            layout.block_size,
            0,
            block_map(&[root_dir], 0),
        ),
    );
    let mut entries = vec![
        (ROOT_INODE, FILE_TYPE_DIRECTORY, "."),
        (ROOT_INODE, FILE_TYPE_DIRECTORY, ".."),
    ];
    for (n, (name, inode, byte)) in FAR_APART_FILES.into_iter().enumerate() {
        let start = FAR_APART_STRIDE_BLOCKS * (n + 1);
        let content = far_apart_content(byte);
        image.write_block(start, &content);
        image.write_inode(
            inode,
            &Ext4Inode::new(
                MODE_REGULAR | 0o644,
                content.len(),
                INODE_FLAG_EXTENTS,
                extent_map(start, to_u16(FAR_APART_FILE_BLOCKS)),
            ),
        );
        entries.push((inode, FILE_TYPE_REGULAR, name));
    }
    image.write_dir_block(root_dir, &entries);
    image
}

pub fn far_apart_ext4_with_shared_attributes() -> (Ext4Image, Range<usize>) {
    let mut image = far_apart_ext4();
    let block = image.layout.blocks - 1;
    let label = with_nul(CND_LABEL);
    image.write_xattr_block(
        block,
        &[(XATTR_INDEX_SECURITY, SELINUX_NAME, label.as_slice())],
    );
    for (_, inode, _) in FAR_APART_FILES {
        image.set_attribute_block(inode, block);
    }
    let at = image.block_offset(block);
    let block_size = image.layout.block_size;
    (image, at..at + block_size)
}

pub const NEXT_FILE_NAME: &str = "next";

pub fn file_next_to_metadata_ext4() -> (Ext4Image, Range<usize>) {
    file_filling_ext4(Ext4Layout::DEFAULT)
}

pub fn file_filling_ext4(layout: Ext4Layout) -> (Ext4Image, Range<usize>) {
    const FILE_INODE: u32 = 12;
    let mut image = Ext4Image::new(layout);
    let block_size = image.layout.block_size;
    let root_dir = image.allocate_block();
    image.write_inode(
        ROOT_INODE,
        &Ext4Inode::new(
            MODE_DIRECTORY | 0o755,
            block_size,
            0,
            block_map(&[root_dir], 0),
        ),
    );
    image.write_dir_block(
        root_dir,
        &[
            (ROOT_INODE, FILE_TYPE_DIRECTORY, "."),
            (ROOT_INODE, FILE_TYPE_DIRECTORY, ".."),
            (FILE_INODE, FILE_TYPE_REGULAR, NEXT_FILE_NAME),
        ],
    );
    let start = root_dir + 1;
    let blocks = image.layout.blocks - start;
    let content = vec![b'n'; blocks * block_size];
    image.write_block(start, &content);
    image.write_inode(
        FILE_INODE,
        &Ext4Inode::new(
            MODE_REGULAR | 0o644,
            content.len(),
            INODE_FLAG_EXTENTS,
            extent_map(start, to_u16(blocks)),
        ),
    );
    let at = image.block_offset(start);
    (image, at..at + content.len())
}

pub const FAR_DIRECTORY_NAME: &str = "far";

pub fn far_directory_ext4() -> (Ext4Image, Range<usize>) {
    const FAR_INODE: u32 = 12;
    let mut image = Ext4Image::new(Ext4Layout::DEFAULT);
    let block_size = image.layout.block_size;
    let directory = |block_map| Ext4Inode::new(MODE_DIRECTORY | 0o755, block_size, 0, block_map);
    let root_dir = image.allocate_block();
    let far_dir = image.layout.blocks - 1;
    image.write_inode(ROOT_INODE, &directory(block_map(&[root_dir], 0)));
    image.write_inode(FAR_INODE, &directory(block_map(&[far_dir], 0)));
    image.write_dir_block(
        root_dir,
        &[
            (ROOT_INODE, FILE_TYPE_DIRECTORY, "."),
            (ROOT_INODE, FILE_TYPE_DIRECTORY, ".."),
            (FAR_INODE, FILE_TYPE_DIRECTORY, FAR_DIRECTORY_NAME),
        ],
    );
    image.write_dir_block(
        far_dir,
        &[
            (FAR_INODE, FILE_TYPE_DIRECTORY, "."),
            (ROOT_INODE, FILE_TYPE_DIRECTORY, ".."),
        ],
    );
    let at = image.block_offset(far_dir);
    (image, at..at + block_size)
}

pub const FRAGMENTED_FILE_NAME: &str = "fragmented";
pub const EMPTY_FILE_NAME: &str = "empty";
pub const FRAGMENTED_INODE: u32 = 12;
pub const EMPTY_INODE: u32 = 13;

/// An image with a file of two extents, listed by a leaf block after its data and with a hole of
/// one block between them, and an empty file.
pub struct FragmentedExt4 {
    pub image: Ext4Image,
    pub content: Vec<u8>,
    pub leaf: Range<usize>,
}

fn extent_leaves(len: usize, extents: &[(u32, u16, usize)]) -> Vec<u8> {
    let mut node = vec![0; len];
    write_extent_header(&mut node, 0);
    put_u16(&mut node, EXTENT_HEADER_ENTRIES, to_u16(extents.len()));
    for (n, &(logical, blocks, start)) in extents.iter().enumerate() {
        let at = EXTENT_HEADER_SIZE + n * EXTENT_SIZE;
        put_u32(&mut node, at + EXTENT_LEAF_BLOCK, logical);
        put_u16(&mut node, at + EXTENT_LEAF_LEN, blocks);
        put_u32(&mut node, at + EXTENT_LEAF_START_LOW, to_u32(start));
    }
    node
}

pub fn fragmented_ext4() -> FragmentedExt4 {
    const TAIL_LEN: usize = 100;
    let mut image = Ext4Image::new(Ext4Layout::DEFAULT);
    let block_size = image.layout.block_size;
    let root_dir = image.allocate_block();
    image.write_inode(
        ROOT_INODE,
        &Ext4Inode::new(
            MODE_DIRECTORY | 0o755,
            block_size,
            0,
            block_map(&[root_dir], 0),
        ),
    );
    image.write_dir_block(
        root_dir,
        &[
            (ROOT_INODE, FILE_TYPE_DIRECTORY, "."),
            (ROOT_INODE, FILE_TYPE_DIRECTORY, ".."),
            (FRAGMENTED_INODE, FILE_TYPE_REGULAR, FRAGMENTED_FILE_NAME),
            (EMPTY_INODE, FILE_TYPE_REGULAR, EMPTY_FILE_NAME),
        ],
    );
    let head = image.allocate_block();
    let other = image.allocate_block();
    let tail = image.allocate_block();
    let leaf = image.allocate_block();
    image.write_block(head, &vec![b'h'; block_size]);
    image.write_block(other, &vec![b'o'; block_size]);
    image.write_block(tail, &vec![b't'; block_size]);
    image.write_block(
        leaf,
        &extent_leaves(block_size, &[(0, 1, head), (2, 1, tail)]),
    );
    let content = [
        vec![b'h'; block_size],
        vec![0; block_size],
        vec![b't'; TAIL_LEN],
    ]
    .concat();
    image.write_inode(
        FRAGMENTED_INODE,
        &Ext4Inode::new(
            MODE_REGULAR | 0o644,
            content.len(),
            INODE_FLAG_EXTENTS,
            extent_index_map(leaf),
        ),
    );
    image.write_inode(
        EMPTY_INODE,
        &Ext4Inode::new(
            MODE_REGULAR | 0o644,
            0,
            INODE_FLAG_EXTENTS,
            extent_leaves(INODE_BLOCK_MAP_LEN, &[]),
        ),
    );
    let leaf_at = image.block_offset(leaf);
    FragmentedExt4 {
        image,
        content,
        leaf: leaf_at..leaf_at + block_size,
    }
}

pub const MAPPED_FILE_NAME: &str = "mapped";
pub const MAPPED_INODE: u32 = 12;

/// An image with a file stored in a block map, whose second direct entry is a hole and whose last
/// two blocks are listed by a single indirect block after them.
pub struct BlockMapExt4 {
    pub image: Ext4Image,
    pub content: Vec<u8>,
    pub indirect: Range<usize>,
}

pub fn block_map_ext4() -> BlockMapExt4 {
    const TAIL_LEN: usize = 100;
    let mut image = Ext4Image::new(Ext4Layout::DEFAULT);
    let block_size = image.layout.block_size;
    let root_dir = image.allocate_block();
    image.write_inode(
        ROOT_INODE,
        &Ext4Inode::new(
            MODE_DIRECTORY | 0o755,
            block_size,
            0,
            block_map(&[root_dir], 0),
        ),
    );
    image.write_dir_block(
        root_dir,
        &[
            (ROOT_INODE, FILE_TYPE_DIRECTORY, "."),
            (ROOT_INODE, FILE_TYPE_DIRECTORY, ".."),
            (MAPPED_INODE, FILE_TYPE_REGULAR, MAPPED_FILE_NAME),
        ],
    );
    let mut content = Vec::new();
    let mut direct = Vec::new();
    for slot in 0..BLOCK_MAP_DIRECT_SLOTS {
        if slot == 1 {
            direct.push(0);
            content.extend(vec![0; block_size]);
            continue;
        }
        let block = image.allocate_block();
        let byte = b'a' + u8::try_from(slot).unwrap();
        image.write_block(block, &vec![byte; block_size]);
        direct.push(block);
        content.extend(vec![byte; block_size]);
    }
    let listed = [image.allocate_block(), image.allocate_block()];
    image.write_block(listed[0], &vec![b'x'; block_size]);
    image.write_block(listed[1], &vec![b'y'; block_size]);
    content.extend(vec![b'x'; block_size]);
    content.extend(vec![b'y'; TAIL_LEN]);
    let table = image.allocate_block();
    image.write_block_table(table, &listed);
    image.write_inode(
        MAPPED_INODE,
        &Ext4Inode::new(
            MODE_REGULAR | 0o644,
            content.len(),
            0,
            block_map(&direct, table),
        ),
    );
    let table_at = image.block_offset(table);
    BlockMapExt4 {
        image,
        content,
        indirect: table_at..table_at + block_size,
    }
}

pub const INLINE_FILE_NAME: &str = "inline";
pub const INLINE_INODE: u32 = 12;

/// An image with a file of 80 bytes stored in its inode: 60 in its block map, the rest in its
/// `system.data` attribute.
pub fn inline_ext4() -> (Ext4Image, Vec<u8>) {
    let content: Vec<u8> = (0..80).collect();
    let mut image = Ext4Image::new(Ext4Layout::DEFAULT);
    let block_size = image.layout.block_size;
    let root_dir = image.allocate_block();
    image.write_inode(
        ROOT_INODE,
        &Ext4Inode::new(
            MODE_DIRECTORY | 0o755,
            block_size,
            0,
            block_map(&[root_dir], 0),
        ),
    );
    image.write_dir_block(
        root_dir,
        &[
            (ROOT_INODE, FILE_TYPE_DIRECTORY, "."),
            (ROOT_INODE, FILE_TYPE_DIRECTORY, ".."),
            (INLINE_INODE, FILE_TYPE_REGULAR, INLINE_FILE_NAME),
        ],
    );
    let (in_block_map, in_attribute) = content.split_at(INODE_BLOCK_MAP_LEN);
    image.write_inode(
        INLINE_INODE,
        &Ext4Inode {
            body_xattrs: &[(XATTR_INDEX_SYSTEM, INLINE_DATA_XATTR_NAME, in_attribute)],
            ..Ext4Inode::new(
                MODE_REGULAR | 0o644,
                content.len(),
                INODE_FLAG_INLINE_DATA,
                in_block_map.to_vec(),
            )
        },
    );
    (image, content)
}
