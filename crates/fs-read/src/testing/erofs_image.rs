// SPDX-License-Identifier: GPL-3.0-only

use super::bytes::{put, put_u16, put_u32, put_u64, to_u16, to_u32};

pub const BLOCK: usize = 4096;
const BLOCK_SIZE_BITS: u8 = 12;
pub const SUPERBLOCK_AT: usize = 1024;
pub const INODE_SLOT: usize = 32;
pub const COMPACT_INODE_LEN: usize = 32;
pub const EXTENDED_INODE_LEN: usize = 64;

const SB_MAGIC: usize = 0;
const MAGIC: u32 = 0xE0F5_E1E2;
const SB_BLKSZBITS: usize = 12;
const SB_ROOT_NID: usize = 14;
const SB_INODES: usize = 16;
const SB_BLOCKS: usize = 36;
const SB_META_BLKADDR: usize = 40;
const SB_XATTR_BLKADDR: usize = 44;
const SB_FEATURE_INCOMPAT: usize = 80;
pub const INCOMPAT_LZ4_0PADDING: u32 = 0x0001;

#[derive(Clone, Copy, Debug, Default)]
pub struct Superblock {
    pub root_nid: u16,
    pub inodes: u64,
    pub blocks: usize,
    pub meta_block: usize,
    pub xattr_block: usize,
    pub incompat: u32,
}

impl Superblock {
    pub fn write(&self, image: &mut [u8]) {
        let superblock = &mut image[SUPERBLOCK_AT..];
        put_u32(superblock, SB_MAGIC, MAGIC);
        superblock[SB_BLKSZBITS] = BLOCK_SIZE_BITS;
        put_u16(superblock, SB_ROOT_NID, self.root_nid);
        put_u64(superblock, SB_INODES, self.inodes);
        put_u32(superblock, SB_BLOCKS, to_u32(self.blocks));
        put_u32(superblock, SB_META_BLKADDR, to_u32(self.meta_block));
        put_u32(superblock, SB_XATTR_BLKADDR, to_u32(self.xattr_block));
        put_u32(superblock, SB_FEATURE_INCOMPAT, self.incompat);
    }
}

const INODE_FORMAT: usize = 0;
pub const INODE_XATTR_ICOUNT: usize = 2;
const INODE_MODE: usize = 4;
const COMPACT_INODE_NLINK: usize = 6;
const INODE_SIZE: usize = 8;
const INODE_RAW_BLKADDR: usize = 16;
const INODE_INO: usize = 20;
const INODE_UID: usize = 24;
const COMPACT_INODE_GID: usize = 26;
const EXTENDED_INODE_GID: usize = 28;
const EXTENDED_INODE_NLINK: usize = 44;
const FORMAT_EXTENDED: u16 = 1;
const FORMAT_LAYOUT_SHIFT: u16 = 1;

#[derive(Clone, Copy, Debug, Default)]
pub enum DataLayout {
    #[default]
    FlatPlain,
    CompressedFull,
    FlatInline,
    CompressedCompact,
    ChunkBased,
}

impl DataLayout {
    const fn number(self) -> u16 {
        match self {
            Self::FlatPlain => 0,
            Self::CompressedFull => 1,
            Self::FlatInline => 2,
            Self::CompressedCompact => 3,
            Self::ChunkBased => 4,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Inode {
    pub extended: bool,
    pub layout: DataLayout,
    pub xattr_icount: u16,
    pub mode: u16,
    pub nlink: u32,
    pub size: u64,
    pub raw_blkaddr: u32,
    pub ino: u32,
    pub uid: u32,
    pub gid: u32,
}

impl Inode {
    /// The bytes of the inode, in its compact or its extended form.
    ///
    /// # Panics
    ///
    /// Panics for a compact inode whose size does not fit a `u32`, or whose link count, user or
    /// group does not fit a `u16`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let layout = self.layout.number() << FORMAT_LAYOUT_SHIFT;
        let len = if self.extended {
            EXTENDED_INODE_LEN
        } else {
            COMPACT_INODE_LEN
        };
        let mut bytes = vec![0; len];
        put_u16(&mut bytes, INODE_XATTR_ICOUNT, self.xattr_icount);
        put_u16(&mut bytes, INODE_MODE, self.mode);
        put_u32(&mut bytes, INODE_RAW_BLKADDR, self.raw_blkaddr);
        put_u32(&mut bytes, INODE_INO, self.ino);
        if self.extended {
            put_u16(&mut bytes, INODE_FORMAT, layout | FORMAT_EXTENDED);
            put_u64(&mut bytes, INODE_SIZE, self.size);
            put_u32(&mut bytes, INODE_UID, self.uid);
            put_u32(&mut bytes, EXTENDED_INODE_GID, self.gid);
            put_u32(&mut bytes, EXTENDED_INODE_NLINK, self.nlink);
        } else {
            put_u16(&mut bytes, INODE_FORMAT, layout);
            put_u32(
                &mut bytes,
                INODE_SIZE,
                u32::try_from(self.size).expect("the size fits a compact inode"),
            );
            for (at, value) in [
                (COMPACT_INODE_NLINK, self.nlink),
                (INODE_UID, self.uid),
                (COMPACT_INODE_GID, self.gid),
            ] {
                put_u16(
                    &mut bytes,
                    at,
                    u16::try_from(value).expect("the value fits a compact inode"),
                );
            }
        }
        bytes
    }

    pub fn write(&self, image: &mut [u8], at: usize) {
        put(image, at, &self.to_bytes());
    }
}

pub const DIRENT_LEN: usize = 12;
pub const DIRENT_NID: usize = 0;
const DIRENT_NAMEOFF: usize = 8;
pub const DIRENT_FILE_TYPE: usize = 10;

#[derive(Clone, Copy, Debug)]
pub enum FileType {
    Regular,
    Directory,
    Symlink,
}

impl FileType {
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::Regular => 1,
            Self::Directory => 2,
            Self::Symlink => 7,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct DirEntry<'a> {
    pub name: &'a str,
    pub nid: u64,
    pub file_type: FileType,
}

/// The erofs directory block built from `entries`, in their order.
///
/// # Panics
///
/// Panics when the entries and their names do not fit one block.
#[must_use]
pub fn directory_block(entries: &[DirEntry<'_>]) -> Vec<u8> {
    let names_at = entries.len() * DIRENT_LEN;
    let mut block = vec![0; names_at];
    let mut names = Vec::new();
    for (n, entry) in entries.iter().enumerate() {
        let at = n * DIRENT_LEN;
        put_u64(&mut block, at + DIRENT_NID, entry.nid);
        put_u16(
            &mut block,
            at + DIRENT_NAMEOFF,
            to_u16(names_at + names.len()),
        );
        block[at + DIRENT_FILE_TYPE] = entry.file_type.number();
        names.extend_from_slice(entry.name.as_bytes());
    }
    block.extend_from_slice(&names);
    assert!(block.len() <= BLOCK, "the directory fits one block");
    block
}
