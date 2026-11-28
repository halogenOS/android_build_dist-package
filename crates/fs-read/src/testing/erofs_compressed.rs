// SPDX-License-Identifier: GPL-3.0-only

use byte_io::to_len;

use super::bytes::{put, put_u16, put_u32, to_u16, to_u32};
use super::erofs_image::{
    BLOCK, DataLayout, DirEntry, FileType, INCOMPAT_LZ4_0PADDING, INODE_SLOT, Inode, Superblock,
    directory_block,
};

const NIBBLE_MAX: usize = 15;
const MIN_MATCH: usize = 4;
const LAST_LITERALS: usize = 5;

fn nibble(length: usize) -> u8 {
    u8::try_from(length.min(NIBBLE_MAX)).expect("a nibble fits a byte")
}

fn push_length_extension(block: &mut Vec<u8>, length: usize) {
    let Some(mut rest) = length.checked_sub(NIBBLE_MAX) else {
        return;
    };
    while rest >= usize::from(u8::MAX) {
        block.push(u8::MAX);
        rest -= usize::from(u8::MAX);
    }
    block.push(u8::try_from(rest).expect("the rest is below 255"));
}

/// `unit` repeated until `len` bytes.
#[must_use]
pub fn repeated(unit: &[u8], len: usize) -> Vec<u8> {
    unit.iter().copied().cycle().take(len).collect()
}

/// An LZ4 block that decodes to `unit` repeated until `len` bytes: `unit` as literals, then one
/// match of the bytes before, then the last 5 bytes as literals.
#[must_use]
pub fn lz4_repeating(unit: &[u8], len: usize) -> Vec<u8> {
    let coded_match_len = len - unit.len() - LAST_LITERALS - MIN_MATCH;
    let mut block = vec![(nibble(unit.len()) << 4) | nibble(coded_match_len)];
    push_length_extension(&mut block, unit.len());
    block.extend_from_slice(unit);
    block.extend_from_slice(&to_u16(unit.len()).to_le_bytes());
    push_length_extension(&mut block, coded_match_len);
    block.push(nibble(LAST_LITERALS) << 4);
    block.extend_from_slice(&repeated(unit, len)[len - LAST_LITERALS..]);
    block
}

/// An LZ4 block that decodes to `data`, all of it as literals.
#[must_use]
pub fn lz4_literals(data: &[u8]) -> Vec<u8> {
    let mut block = vec![nibble(data.len()) << 4];
    push_length_extension(&mut block, data.len());
    block.extend_from_slice(data);
    block
}

const MAP_HEADER_LEN: usize = 8;
/// The offset of the advise field in the map header of a compressed inode.
pub const HEADER_ADVISE: usize = 4;
const HEADER_ALGORITHMS: usize = 6;
/// The offset of the logical cluster size field in the map header of a compressed inode.
pub const HEADER_CLUSTER_BITS: usize = 7;
const ADVISE_COMPACTED_2B: u16 = 0x0001;
const ADVISE_BIG_PCLUSTER: u16 = 0x0002 | 0x0004;
const FULL_INDEX_AFTER_HEADER: usize = 16;
const FULL_ENTRY_LEN: usize = 8;
/// The offset of the cluster offset in an entry of a full index.
pub const FULL_CLUSTER_OFFSET: usize = 2;
/// The offset of the block address of the physical cluster in an entry of a full index.
pub const FULL_BLKADDR: usize = 4;
/// The offset of the distance to the head in a non-head entry of a full index, which shares its
/// place with the block address.
pub const FULL_DELTA0: usize = 4;
/// The bit of the first non-head entry of a big physical cluster that marks its block count.
pub const BLOCK_COUNT_FLAG: u16 = 0x0800;
const BLOCK_COUNT_MAX: usize = 0x07ff;
const COMPACT_TYPE_SHIFT: u32 = 12;

/// The type of the logical cluster at the start of a physical cluster.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Head {
    /// The physical cluster is stored uncompressed.
    Plain,
    /// The physical cluster is compressed with the first algorithm of the image.
    Head1,
    /// The physical cluster is compressed with the second algorithm of the image.
    Head2,
}

impl Head {
    const fn type_bits(self) -> u16 {
        match self {
            Self::Plain => 0,
            Self::Head1 => 1,
            Self::Head2 => 3,
        }
    }
}

const NON_HEAD_TYPE_BITS: u16 = 2;

/// The form of the index of logical clusters of a compressed file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IndexKind {
    /// An entry of 8 bytes for each logical cluster.
    Full,
    /// Entries of 2 bytes, packed in zones.
    Compact,
}

#[derive(Clone, Copy)]
enum Slot {
    Head {
        head: Head,
        offset: u16,
        blkaddr: u32,
        blocks: u32,
    },
    NonHead {
        field: u16,
    },
}

impl Slot {
    fn compact_bits(self) -> u16 {
        match self {
            Self::Head { head, offset, .. } => {
                assert!(
                    offset < (1 << COMPACT_TYPE_SHIFT),
                    "the offset fits 12 bits"
                );
                (head.type_bits() << COMPACT_TYPE_SHIFT) | offset
            }
            Self::NonHead { field } => (NON_HEAD_TYPE_BITS << COMPACT_TYPE_SHIFT) | field,
        }
    }

    fn full_entry(self) -> [u8; FULL_ENTRY_LEN] {
        let mut entry = [0; FULL_ENTRY_LEN];
        match self {
            Self::Head {
                head,
                offset,
                blkaddr,
                ..
            } => {
                put_u16(&mut entry, 0, head.type_bits());
                put_u16(&mut entry, FULL_CLUSTER_OFFSET, offset);
                put_u32(&mut entry, FULL_BLKADDR, blkaddr);
            }
            Self::NonHead { field } => {
                put_u16(&mut entry, 0, NON_HEAD_TYPE_BITS);
                put_u16(&mut entry, FULL_DELTA0, field);
            }
        }
        entry
    }
}

const GROUP_LEN: usize = 8;
const GROUP_ENTRIES: usize = 2;
const GROUP_BASE: usize = 4;
const PACK_LEN: usize = 32;
const PACK_ENTRIES: usize = 16;
const PACK_ENTRY_BITS: usize = 14;
const PACK_BASE: usize = 28;
const ZONE_ALIGNMENT: usize = 32;
const BYTES_PER_GROUP_ENTRY: usize = 4;

#[derive(Clone, Copy, Debug)]
struct Zones {
    initial: usize,
    packed: usize,
    tail: usize,
}

impl Zones {
    fn new(first_at: usize, count: usize) -> Self {
        let to_alignment = (ZONE_ALIGNMENT - first_at % ZONE_ALIGNMENT) / BYTES_PER_GROUP_ENTRY;
        let initial = (to_alignment % (ZONE_ALIGNMENT / BYTES_PER_GROUP_ENTRY)).min(count);
        let packed = (count - initial) / PACK_ENTRIES * PACK_ENTRIES;
        Self {
            initial,
            packed,
            tail: count - initial - packed,
        }
    }

    fn len(self) -> usize {
        self.initial.div_ceil(GROUP_ENTRIES) * GROUP_LEN
            + self.packed / PACK_ENTRIES * PACK_LEN
            + self.tail.div_ceil(GROUP_ENTRIES) * GROUP_LEN
    }
}

fn region_base(region: &[Slot], big: bool) -> u32 {
    let mut heads = region.iter().filter_map(|slot| match slot {
        Slot::Head { blkaddr, .. } => Some(*blkaddr),
        Slot::NonHead { .. } => None,
    });
    let Some(first) = heads.next() else {
        return 0;
    };
    if big {
        return first;
    }
    for (before, blkaddr) in heads.enumerate() {
        assert_eq!(
            blkaddr,
            first + to_u32(before + 1),
            "the heads of a region of one-block pclusters follow each other"
        );
    }
    first - 1
}

fn group_bytes(region: &[Slot], big: bool) -> [u8; GROUP_LEN] {
    let mut group = [0; GROUP_LEN];
    for (n, slot) in region.iter().enumerate() {
        put_u16(&mut group, 2 * n, slot.compact_bits());
    }
    put_u32(&mut group, GROUP_BASE, region_base(region, big));
    group
}

fn pack_bytes(region: &[Slot], big: bool) -> [u8; PACK_LEN] {
    let mut pack = [0; PACK_LEN];
    for (n, slot) in region.iter().enumerate() {
        for bit in 0..PACK_ENTRY_BITS {
            if (slot.compact_bits() >> bit) & 1 != 0 {
                let at = n * PACK_ENTRY_BITS + bit;
                pack[at / 8] |= 1 << (at % 8);
            }
        }
    }
    put_u32(&mut pack, PACK_BASE, region_base(region, big));
    pack
}

fn compact_index(first_at: usize, slots: &[Slot], big: bool) -> Vec<u8> {
    let zones = Zones::new(first_at, slots.len());
    let (initial, rest) = slots.split_at(zones.initial);
    let (packed, tail) = rest.split_at(zones.packed);
    let mut bytes = Vec::with_capacity(zones.len());
    for region in initial.chunks(GROUP_ENTRIES) {
        bytes.extend_from_slice(&group_bytes(region, big));
    }
    for region in packed.chunks(PACK_ENTRIES) {
        bytes.extend_from_slice(&pack_bytes(region, big));
    }
    for region in tail.chunks(GROUP_ENTRIES) {
        bytes.extend_from_slice(&group_bytes(region, big));
    }
    bytes
}

const META_BLOCK: usize = 1;
const ROOT_NID: u16 = 1;
const FILE_NID: u16 = 2;
/// The name of the compressed file in the root directory of the image.
pub const FILE_NAME: &str = "file";
const MAP_HEADER_ALIGNMENT: usize = 8;

/// A physical cluster as the image stores it.
#[derive(Clone, Debug)]
pub struct Stored {
    /// The stored bytes, without padding.
    pub bytes: Vec<u8>,
    /// The number of blocks that the cluster takes.
    pub blocks: usize,
    /// Whether the bytes are an LZ4 block, which the image pads with zeros before it.
    pub compressed: bool,
}

impl Stored {
    /// A cluster of `blocks` blocks that stores `bytes` uncompressed.
    #[must_use]
    pub fn plain(bytes: Vec<u8>, blocks: usize) -> Self {
        Self {
            bytes,
            blocks,
            compressed: false,
        }
    }

    /// A cluster of `blocks` blocks that stores the LZ4 block `bytes`.
    #[must_use]
    pub fn lz4(bytes: Vec<u8>, blocks: usize) -> Self {
        Self {
            bytes,
            blocks,
            compressed: true,
        }
    }
}

/// A part of the file stored by one physical cluster.
#[derive(Clone, Copy, Debug)]
pub struct Extent {
    /// The offset in the file at which the part starts.
    pub start: u64,
    /// The type of the logical cluster at the start of the part.
    pub head: Head,
    /// The index in [`CompressedImage::stored`] of the physical cluster of the part.
    pub stored: usize,
}

/// The places of the parts of a built image.
#[derive(Clone, Copy, Debug)]
pub struct ImageLayout {
    /// The offset of the inode of the file.
    pub file_inode_at: usize,
    /// The offset of the map header of the file.
    pub header_at: usize,
    /// The offset of the index of the file.
    pub index_at: usize,
    /// The block of the root directory.
    pub directory_block: usize,
    /// The block of the first physical cluster.
    pub first_stored_block: usize,
    /// The number of blocks of the image.
    pub blocks: usize,
}

impl ImageLayout {
    /// The offset of the entry of logical cluster `cluster` in a full index.
    #[must_use]
    pub const fn full_entry_at(&self, cluster: usize) -> usize {
        self.index_at + cluster * FULL_ENTRY_LEN
    }
}

/// An EROFS image whose root directory contains one compressed file, [`FILE_NAME`].
#[derive(Clone, Debug)]
pub struct CompressedImage {
    /// The number of bytes of the file.
    pub size: u64,
    /// The form of the index of the file.
    pub index: IndexKind,
    /// The size of a logical cluster as a shift of the block size.
    pub cluster_bits_above_block: u8,
    /// Whether a physical cluster can take more than one block.
    pub big_pclusters: bool,
    /// Whether the image sets the `LZ4_0PADDING` feature, which pads LZ4 blocks with zeros before
    /// them.
    pub lz4_zero_padding: bool,
    /// The algorithms field of the map header.
    pub algorithms: u8,
    /// Whether the inode of the file has the extended form.
    pub extended_inode: bool,
    /// The extended attribute count field of the inode of the file.
    pub xattr_icount: u16,
    /// The parts of the file, in the order of the file.
    pub extents: Vec<Extent>,
    /// The physical clusters, in the order of the image.
    pub stored: Vec<Stored>,
}

impl CompressedImage {
    /// An image of a file of `size` bytes with an index of `index`, logical clusters of one block,
    /// LZ4 zero padding and without parts yet.
    #[must_use]
    pub fn new(size: u64, index: IndexKind) -> Self {
        Self {
            size,
            index,
            cluster_bits_above_block: 0,
            big_pclusters: false,
            lz4_zero_padding: true,
            algorithms: 0,
            extended_inode: false,
            xattr_icount: 0,
            extents: Vec::new(),
            stored: Vec::new(),
        }
    }

    /// The number of bytes of a logical cluster.
    #[must_use]
    pub fn cluster_size(&self) -> u64 {
        to_len(BLOCK) << self.cluster_bits_above_block
    }

    fn clusters(&self) -> usize {
        usize::try_from(self.size.div_ceil(self.cluster_size()))
            .expect("the clusters of the file fit memory")
    }

    fn default_blocks(&self) -> u32 {
        if self.big_pclusters {
            1 << self.cluster_bits_above_block
        } else {
            1
        }
    }

    fn xattr_area_len(&self) -> usize {
        match self.xattr_icount {
            0 => 0,
            icount => 12 + 4 * usize::from(icount - 1),
        }
    }

    fn blkaddr_of(&self, stored: usize, first_stored_block: usize) -> usize {
        first_stored_block
            + self.stored[..stored]
                .iter()
                .map(|pcluster| pcluster.blocks)
                .sum::<usize>()
    }

    /// The places of the parts of the image written by [`Self::build`].
    #[must_use]
    pub fn layout(&self) -> ImageLayout {
        let file_inode_at = META_BLOCK * BLOCK + usize::from(FILE_NID) * INODE_SLOT;
        let inode_len = self.file_inode().to_bytes().len();
        let header_at = (file_inode_at + inode_len + self.xattr_area_len())
            .next_multiple_of(MAP_HEADER_ALIGNMENT);
        let (index_at, entries_len) = match self.index {
            IndexKind::Full => (
                header_at + FULL_INDEX_AFTER_HEADER,
                self.clusters() * FULL_ENTRY_LEN,
            ),
            IndexKind::Compact => {
                let index_at = header_at + MAP_HEADER_LEN;
                (index_at, Zones::new(index_at, self.clusters()).len())
            }
        };
        let directory_block = (index_at + entries_len).div_ceil(BLOCK);
        let first_stored_block = directory_block + 1;
        ImageLayout {
            file_inode_at,
            header_at,
            index_at,
            directory_block,
            first_stored_block,
            blocks: self.blkaddr_of(self.stored.len(), first_stored_block),
        }
    }

    fn file_inode(&self) -> Inode {
        Inode {
            extended: self.extended_inode,
            layout: match self.index {
                IndexKind::Full => DataLayout::CompressedFull,
                IndexKind::Compact => DataLayout::CompressedCompact,
            },
            xattr_icount: self.xattr_icount,
            mode: 0o100_644,
            nlink: 1,
            size: self.size,
            ino: 2,
            ..Inode::default()
        }
    }

    fn slots(&self, layout: &ImageLayout) -> Vec<Slot> {
        let mut heads: Vec<Option<Slot>> = vec![None; self.clusters()];
        for extent in &self.extents {
            let cluster = usize::try_from(extent.start / self.cluster_size())
                .expect("the cluster fits memory");
            assert!(heads[cluster].is_none(), "a cluster has one head");
            heads[cluster] = Some(Slot::Head {
                head: extent.head,
                offset: u16::try_from(extent.start % self.cluster_size())
                    .expect("the offset fits 16 bits"),
                blkaddr: to_u32(self.blkaddr_of(extent.stored, layout.first_stored_block)),
                blocks: to_u32(self.stored[extent.stored].blocks),
            });
        }
        let mut last_head = 0;
        let mut last_blocks = 0;
        let slots: Vec<Slot> = heads
            .into_iter()
            .enumerate()
            .map(|(cluster, head)| {
                if let Some(slot) = head {
                    if let Slot::Head { blocks, .. } = slot {
                        (last_head, last_blocks) = (cluster, blocks);
                    }
                    return slot;
                }
                let field = if self.big_pclusters && cluster == last_head + 1 {
                    let count = usize::try_from(last_blocks).unwrap();
                    assert!(count <= BLOCK_COUNT_MAX, "the block count fits 11 bits");
                    BLOCK_COUNT_FLAG | to_u16(count)
                } else {
                    to_u16((cluster - last_head).min(BLOCK_COUNT_MAX))
                };
                Slot::NonHead { field }
            })
            .collect();
        self.check_block_counts(&slots);
        slots
    }

    fn check_block_counts(&self, slots: &[Slot]) {
        for (n, slot) in slots.iter().enumerate() {
            if let Slot::Head { blocks, .. } = slot {
                let next = slots.get(n + 1);
                let counted = self.big_pclusters && matches!(next, Some(Slot::NonHead { .. }));
                let default = if next.is_some() {
                    self.default_blocks()
                } else {
                    1
                };
                assert!(
                    counted || *blocks == default,
                    "a pcluster without a block count has the default block count"
                );
            }
        }
    }

    fn index_bytes(&self, layout: &ImageLayout) -> Vec<u8> {
        let slots = self.slots(layout);
        let mut advise = 0;
        if self.index == IndexKind::Compact {
            advise |= ADVISE_COMPACTED_2B;
        }
        if self.big_pclusters {
            advise |= ADVISE_BIG_PCLUSTER;
        }
        let mut bytes = vec![0; MAP_HEADER_LEN];
        put_u16(&mut bytes, HEADER_ADVISE, advise);
        bytes[HEADER_ALGORITHMS] = self.algorithms;
        bytes[HEADER_CLUSTER_BITS] = self.cluster_bits_above_block;
        match self.index {
            IndexKind::Full => {
                bytes.resize(FULL_INDEX_AFTER_HEADER, 0);
                for slot in slots {
                    bytes.extend_from_slice(&slot.full_entry());
                }
            }
            IndexKind::Compact => {
                bytes.extend_from_slice(&compact_index(
                    layout.index_at,
                    &slots,
                    self.big_pclusters,
                ));
            }
        }
        bytes
    }

    /// The bytes of the image.
    #[must_use]
    pub fn build(&self) -> Vec<u8> {
        let layout = self.layout();
        let mut image = vec![0; layout.blocks * BLOCK];
        Superblock {
            root_nid: ROOT_NID,
            inodes: 2,
            blocks: layout.blocks,
            meta_block: META_BLOCK,
            incompat: if self.lz4_zero_padding {
                INCOMPAT_LZ4_0PADDING
            } else {
                0
            },
            ..Superblock::default()
        }
        .write(&mut image);
        let directory = directory_block(&[
            DirEntry {
                name: ".",
                nid: u64::from(ROOT_NID),
                file_type: FileType::Directory,
            },
            DirEntry {
                name: "..",
                nid: u64::from(ROOT_NID),
                file_type: FileType::Directory,
            },
            DirEntry {
                name: FILE_NAME,
                nid: u64::from(FILE_NID),
                file_type: FileType::Regular,
            },
        ]);
        put(&mut image, layout.directory_block * BLOCK, &directory);
        Inode {
            mode: 0o040_755,
            nlink: 2,
            size: to_len(directory.len()),
            raw_blkaddr: to_u32(layout.directory_block),
            ino: 1,
            ..Inode::default()
        }
        .write(&mut image, META_BLOCK * BLOCK + INODE_SLOT);
        self.file_inode().write(&mut image, layout.file_inode_at);
        put(&mut image, layout.header_at, &self.index_bytes(&layout));
        self.write_stored(&mut image, &layout);
        image
    }

    fn write_stored(&self, image: &mut [u8], layout: &ImageLayout) {
        for (n, pcluster) in self.stored.iter().enumerate() {
            let span = pcluster.blocks * BLOCK;
            assert!(pcluster.bytes.len() <= span, "a pcluster fits its blocks");
            let blkaddr = self.blkaddr_of(n, layout.first_stored_block);
            let padded = pcluster.compressed && self.lz4_zero_padding;
            let start = if padded {
                span - pcluster.bytes.len()
            } else {
                0
            };
            put(image, blkaddr * BLOCK + start, &pcluster.bytes);
        }
    }
}
