use std::ops::Range;

use byte_io::to_len;
use fs_read::testing::erofs_image::{
    COMPACT_INODE_LEN, DIRENT_LEN, DataLayout, DirEntry, EXTENDED_INODE_LEN, FileType, INODE_SLOT,
    Inode, Superblock, directory_block,
};

pub use fs_read::testing::erofs_image::{DIRENT_FILE_TYPE, DIRENT_NID, INODE_XATTR_ICOUNT};

use super::support::{
    BLOCK, CAPABILITY_NAME, CND_GID, CND_LABEL, ROOT_LABEL, SELINUX_NAME, SHELL_GID,
    XATTR_INDEX_SECURITY, cnd_capabilities, put, put_u16, to_u16, to_u32,
};

pub const XATTR_HEADER_SIZE: usize = 12;
pub const XATTR_SHARED_COUNT: usize = 4;
const SHARED_ID_SIZE: usize = 4;
const XATTR_ENTRY_NAME_LEN: usize = 0;
pub const XATTR_ENTRY_INDEX: usize = 1;
const XATTR_ENTRY_VALUE_SIZE: usize = 2;
pub const XATTR_ENTRY_HEADER_SIZE: usize = 4;
const XATTR_ALIGNMENT: usize = 4;

pub const FILE_TYPE_DIRECTORY: u8 = FileType::Directory.number();

const META_BLOCK: usize = 1;
const ROOT_DIR_BLOCK: usize = 2;
const FILE_BLOCK: usize = 3;
const LINK_BLOCK: usize = 4;
const SHARED_BLOCK: usize = 5;
const BLOCKS: usize = 6;
pub const ROOT_NID: u64 = 0;
const CND_NID: u64 = 3;
pub const LINK_NID: u64 = 7;
const SHARED_AT: usize = 64;
pub const CND_DIRENT: usize = 2;
pub const CND_CONTENT: &[u8] = b"hello erofs";
pub const LINK_TARGET: &str = "/vendor/bin/cnd";

pub fn inode_at(nid: u64) -> usize {
    META_BLOCK * BLOCK + usize::try_from(nid).unwrap() * INODE_SLOT
}

pub fn root_first_entry_at() -> usize {
    inode_at(ROOT_NID) + COMPACT_INODE_LEN + XATTR_HEADER_SIZE
}

pub fn cnd_xattr_area_at() -> usize {
    inode_at(CND_NID) + EXTENDED_INODE_LEN
}

pub fn metadata_block() -> Range<usize> {
    META_BLOCK * BLOCK..(META_BLOCK + 1) * BLOCK
}

pub fn shared_attribute_area() -> Range<usize> {
    SHARED_BLOCK * BLOCK..(SHARED_BLOCK + 1) * BLOCK
}

pub fn root_dirent_at(index: usize) -> usize {
    ROOT_DIR_BLOCK * BLOCK + index * DIRENT_LEN
}

fn xattr_entry(name: &str, value: &[u8]) -> Vec<u8> {
    let mut entry = vec![0; XATTR_ENTRY_HEADER_SIZE];
    entry[XATTR_ENTRY_NAME_LEN] = u8::try_from(name.len()).unwrap();
    entry[XATTR_ENTRY_INDEX] = XATTR_INDEX_SECURITY;
    put_u16(&mut entry, XATTR_ENTRY_VALUE_SIZE, to_u16(value.len()));
    entry.extend_from_slice(name.as_bytes());
    entry.extend_from_slice(value);
    entry.resize(entry.len().next_multiple_of(XATTR_ALIGNMENT), 0);
    entry
}

pub fn synthetic_erofs() -> Vec<u8> {
    synthetic_image(BLOCKS, FILE_BLOCK, CND_CONTENT.len())
}

pub fn erofs_with_large_file(blocks: usize) -> (Vec<u8>, Range<usize>) {
    let mut image = synthetic_image(BLOCKS + blocks, BLOCKS, blocks * BLOCK);
    let content = BLOCKS * BLOCK..(BLOCKS + blocks) * BLOCK;
    image[content.clone()].fill(b'x');
    (image, content)
}

fn synthetic_image(blocks: usize, file_block: usize, file_len: usize) -> Vec<u8> {
    let mut image = vec![0_u8; blocks * BLOCK];
    Superblock {
        root_nid: 0,
        inodes: 3,
        blocks,
        meta_block: META_BLOCK,
        xattr_block: SHARED_BLOCK,
        ..Superblock::default()
    }
    .write(&mut image);
    let dir_size = write_data_blocks(&mut image);
    write_root_inode(&mut image, dir_size);
    write_cnd_inode(&mut image, file_block, file_len);
    write_link_inode(&mut image);
    image
}

fn write_data_blocks(image: &mut [u8]) -> usize {
    let dir = directory_block(&[
        DirEntry {
            name: ".",
            nid: ROOT_NID,
            file_type: FileType::Directory,
        },
        DirEntry {
            name: "..",
            nid: ROOT_NID,
            file_type: FileType::Directory,
        },
        DirEntry {
            name: "cnd",
            nid: CND_NID,
            file_type: FileType::Regular,
        },
        DirEntry {
            name: "link",
            nid: LINK_NID,
            file_type: FileType::Symlink,
        },
    ]);
    put(image, ROOT_DIR_BLOCK * BLOCK, &dir);
    put(image, FILE_BLOCK * BLOCK, CND_CONTENT);
    put(image, LINK_BLOCK * BLOCK, LINK_TARGET.as_bytes());
    let shared = xattr_entry(SELINUX_NAME, CND_LABEL.as_bytes());
    put(image, SHARED_BLOCK * BLOCK + SHARED_AT, &shared);
    dir.len()
}

fn xattr_icount(area_len: usize) -> u16 {
    to_u16((area_len - XATTR_HEADER_SIZE) / XATTR_ALIGNMENT + 1)
}

fn write_root_inode(image: &mut [u8], dir_size: usize) {
    let entry = xattr_entry(SELINUX_NAME, ROOT_LABEL.as_bytes());
    Inode {
        xattr_icount: xattr_icount(XATTR_HEADER_SIZE + entry.len()),
        mode: 0o040_755,
        nlink: 2,
        size: to_len(dir_size),
        raw_blkaddr: to_u32(ROOT_DIR_BLOCK),
        ino: 1,
        gid: SHELL_GID,
        ..Inode::default()
    }
    .write(image, inode_at(ROOT_NID));
    put(image, root_first_entry_at(), &entry);
}

fn write_cnd_inode(image: &mut [u8], file_block: usize, file_len: usize) {
    let capabilities = xattr_entry(CAPABILITY_NAME, &cnd_capabilities().to_xattr_value());
    let area_len = XATTR_HEADER_SIZE + SHARED_ID_SIZE + capabilities.len();
    Inode {
        extended: true,
        layout: DataLayout::FlatPlain,
        xattr_icount: xattr_icount(area_len),
        mode: 0o100_755,
        nlink: 1,
        size: to_len(file_len),
        raw_blkaddr: to_u32(file_block),
        ino: 2,
        uid: 100_000,
        gid: CND_GID,
    }
    .write(image, inode_at(CND_NID));
    let area = cnd_xattr_area_at();
    image[area + XATTR_SHARED_COUNT] = 1;
    put(
        image,
        area + XATTR_HEADER_SIZE,
        &to_u32(SHARED_AT / XATTR_ALIGNMENT).to_le_bytes(),
    );
    put(
        image,
        area + XATTR_HEADER_SIZE + SHARED_ID_SIZE,
        &capabilities,
    );
}

fn write_link_inode(image: &mut [u8]) {
    Inode {
        mode: 0o120_755,
        nlink: 1,
        size: to_len(LINK_TARGET.len()),
        raw_blkaddr: to_u32(LINK_BLOCK),
        ino: 3,
        gid: SHELL_GID,
        ..Inode::default()
    }
    .write(image, inode_at(LINK_NID));
}
