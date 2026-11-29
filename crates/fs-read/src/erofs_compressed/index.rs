// SPDX-License-Identifier: GPL-3.0-only

use byte_io::to_len;

use super::decode::{Coding, PclusterAlgorithm};
use super::{CompressedFile, IndexLayout};
use crate::error::{Corruption, FsReadError, UnsupportedLayout};
use crate::image_bytes::{ImageBytes, ReadWindow};

const HEADER_LEN: usize = 8;
const HEADER_ADVISE: usize = 4;
const HEADER_ALGORITHMS: usize = 6;
const HEADER_CLUSTER_BITS: usize = 7;
const ADVISE_COMPACTED_2B: u16 = 0x0001;
const ADVISE_BIG_PCLUSTER: u16 = 0x0002 | 0x0004;
const ADVISE_DATA_OUTSIDE_PCLUSTERS: u16 = 0x0008 | 0x0010 | 0x0020;
const CLUSTER_BITS_ABOVE_BLOCK: u8 = 0x07;
const CLUSTER_BITS_WHOLE_FILE_FRAGMENT: u8 = 0x80;
const MAX_COMPACT_CLUSTER_BITS: u32 = 12;

const ALGORITHM_BITS: u32 = 4;
const ALGORITHM_MASK: u8 = 0x0f;

const FULL_INDEX_OFFSET: u64 = 16;
const FULL_ENTRY_LEN: usize = 8;
const FULL_ADVISE: usize = 0;
const FULL_CLUSTER_OFFSET: usize = 2;
const FULL_BLKADDR: usize = 4;
const FULL_DELTA0: usize = 4;
const FULL_HOLE: u16 = 1 << 14;

const GROUP_LEN: usize = 8;
const GROUP_ENTRIES: u64 = 2;
const GROUP_ENTRY_LEN: usize = 2;
const GROUP_BASE: usize = 4;
const GROUP_ENTRY_BYTES: u64 = 4;
const PACK_LEN: usize = 32;
const PACK_ENTRIES: u64 = 16;
const PACK_ENTRY_BITS: usize = 14;
const PACK_ENTRY_HIGH_MASK: u8 = 0x3f;
const PACK_BASE: usize = 28;
const ZONE_ALIGNMENT: u64 = 32;

const COMPACT_TYPE_SHIFT: u32 = 12;
const COMPACT_VALUE_MASK: u16 = 0x0fff;

const BLOCK_COUNT_FLAG: u16 = 0x0800;
const BLOCK_COUNT_MASK: u16 = 0x07ff;

const LCLUSTER_TYPE_MASK: u16 = 3;
const LCLUSTER_PLAIN: u16 = 0;
const LCLUSTER_HEAD1: u16 = 1;
const LCLUSTER_NONHEAD: u16 = 2;

#[derive(Clone, Copy)]
enum HeadKind {
    Plain,
    Head1,
    Head2,
}

enum LclusterType {
    Head(HeadKind),
    NonHead,
}

impl LclusterType {
    fn of(bits: u16) -> Self {
        match bits & LCLUSTER_TYPE_MASK {
            LCLUSTER_PLAIN => Self::Head(HeadKind::Plain),
            LCLUSTER_HEAD1 => Self::Head(HeadKind::Head1),
            LCLUSTER_NONHEAD => Self::NonHead,
            _ => Self::Head(HeadKind::Head2),
        }
    }
}

#[derive(Clone, Copy)]
struct Algorithms {
    head1: PclusterAlgorithm,
    head2: PclusterAlgorithm,
}

impl Algorithms {
    const fn of_byte(byte: u8) -> Self {
        Self {
            head1: PclusterAlgorithm::of_id(byte & ALGORITHM_MASK),
            head2: PclusterAlgorithm::of_id(byte >> ALGORITHM_BITS),
        }
    }

    const fn coding(self, head: HeadKind) -> Coding {
        match head {
            HeadKind::Plain => Coding::Plain,
            HeadKind::Head1 => Coding::Compressed(self.head1),
            HeadKind::Head2 => Coding::Compressed(self.head2),
        }
    }
}

struct MapHeader {
    advise: u16,
    algorithms: Algorithms,
    cluster_bits: u32,
    blocks_per_cluster: u32,
}

impl MapHeader {
    fn read(file: &CompressedFile) -> Result<Self, FsReadError> {
        let bytes = file.image.read(file.header_at, HEADER_LEN)?;
        let advise = bytes.u16(HEADER_ADVISE)?;
        let cluster_byte = bytes.u8(HEADER_CLUSTER_BITS)?;
        if advise & ADVISE_DATA_OUTSIDE_PCLUSTERS != 0
            || cluster_byte & CLUSTER_BITS_WHOLE_FILE_FRAGMENT != 0
        {
            return Err(bytes.unsupported(UnsupportedLayout::PclusterTailPacking));
        }
        let above_block = u32::from(cluster_byte & CLUSTER_BITS_ABOVE_BLOCK);
        Ok(Self {
            advise,
            algorithms: Algorithms::of_byte(bytes.u8(HEADER_ALGORITHMS)?),
            cluster_bits: file.block_size.trailing_zeros() + above_block,
            blocks_per_cluster: 1 << above_block,
        })
    }

    const fn cluster_size(&self) -> u64 {
        1 << self.cluster_bits
    }
}

#[derive(Clone, Copy)]
enum Address {
    Stored(u32),
    Shared { region: u64, base: u32 },
}

enum Lcluster {
    Head {
        kind: HeadKind,
        offset: u16,
        address: Address,
    },
    NonHead {
        block_count: Option<u16>,
    },
}

impl Lcluster {
    fn of_compact_entry(bits: u16, address: Address) -> Self {
        let value = bits & COMPACT_VALUE_MASK;
        match LclusterType::of(bits >> COMPACT_TYPE_SHIFT) {
            LclusterType::Head(kind) => Self::Head {
                kind,
                offset: value,
                address,
            },
            LclusterType::NonHead => Self::NonHead {
                block_count: block_count_of(value),
            },
        }
    }
}

fn block_count_of(field: u16) -> Option<u16> {
    (field & BLOCK_COUNT_FLAG != 0).then_some(field & BLOCK_COUNT_MASK)
}

enum Place {
    Group { at: u64, entry: u64 },
    Pack { at: u64, entry: u64 },
}

struct CompactZones {
    first_at: u64,
    initial: u64,
    packed: u64,
}

impl CompactZones {
    fn new(first_at: u64, count: u64) -> Self {
        let to_alignment = (ZONE_ALIGNMENT - first_at % ZONE_ALIGNMENT) / GROUP_ENTRY_BYTES;
        let initial = (to_alignment % (ZONE_ALIGNMENT / GROUP_ENTRY_BYTES)).min(count);
        Self {
            first_at,
            initial,
            packed: (count - initial) / PACK_ENTRIES * PACK_ENTRIES,
        }
    }

    fn locate(&self, image: &ImageBytes, number: u64) -> Result<Place, FsReadError> {
        let packs_at = image.locate(
            self.first_at,
            self.initial.div_ceil(GROUP_ENTRIES),
            GROUP_LEN,
        )?;
        let Some(after_initial) = number.checked_sub(self.initial) else {
            return Ok(Place::Group {
                at: image.locate(self.first_at, number / GROUP_ENTRIES, GROUP_LEN)?,
                entry: number % GROUP_ENTRIES,
            });
        };
        if after_initial < self.packed {
            return Ok(Place::Pack {
                at: image.locate(packs_at, after_initial / PACK_ENTRIES, PACK_LEN)?,
                entry: after_initial % PACK_ENTRIES,
            });
        }
        let tail_at = image.locate(packs_at, self.packed / PACK_ENTRIES, PACK_LEN)?;
        let after_packs = after_initial - self.packed;
        Ok(Place::Group {
            at: image.locate(tail_at, after_packs / GROUP_ENTRIES, GROUP_LEN)?,
            entry: after_packs % GROUP_ENTRIES,
        })
    }
}

struct ClusterIndex {
    image: ImageBytes,
    entries: ReadWindow,
    layout: IndexLayout,
    first_at: u64,
    count: u64,
}

impl ClusterIndex {
    fn open(file: &CompressedFile, header: &MapHeader, size: u64) -> Result<Self, FsReadError> {
        let first_entry = match file.index {
            IndexLayout::Full => FULL_INDEX_OFFSET,
            IndexLayout::Compact => {
                if header.cluster_bits > MAX_COMPACT_CLUSTER_BITS
                    || header.advise & ADVISE_COMPACTED_2B == 0
                {
                    return Err(file.image.unsupported(UnsupportedLayout::CompactIndexShape));
                }
                to_len(HEADER_LEN)
            }
        };
        Ok(Self {
            image: file.image.clone(),
            entries: ReadWindow::new(file.image.clone(), file.block_size),
            layout: file.index,
            first_at: file.image.add(file.header_at, first_entry)?,
            count: size.div_ceil(header.cluster_size()),
        })
    }

    fn zones(&self) -> CompactZones {
        CompactZones::new(self.first_at, self.count)
    }

    fn end(&self) -> Result<u64, FsReadError> {
        let Some(last) = self.count.checked_sub(1) else {
            return Ok(self.first_at);
        };
        let (at, len) = match self.layout {
            IndexLayout::Full => (
                self.image.locate(self.first_at, last, FULL_ENTRY_LEN)?,
                FULL_ENTRY_LEN,
            ),
            IndexLayout::Compact => match self.zones().locate(&self.image, last)? {
                Place::Group { at, .. } => (at, GROUP_LEN),
                Place::Pack { at, .. } => (at, PACK_LEN),
            },
        };
        self.image.add(at, to_len(len))
    }

    fn cluster(&self, number: u64) -> Result<Lcluster, FsReadError> {
        match self.layout {
            IndexLayout::Full => {
                self.full_cluster(self.image.locate(self.first_at, number, FULL_ENTRY_LEN)?)
            }
            IndexLayout::Compact => match self.zones().locate(&self.image, number)? {
                Place::Group { at, entry } => self.group_cluster(at, entry),
                Place::Pack { at, entry } => self.pack_cluster(at, entry),
            },
        }
    }

    fn full_cluster(&self, at: u64) -> Result<Lcluster, FsReadError> {
        let entry = self.entries.read(at, FULL_ENTRY_LEN)?;
        let advise = entry.u16(FULL_ADVISE)?;
        match LclusterType::of(advise) {
            LclusterType::Head(_) if advise & FULL_HOLE != 0 => {
                Err(entry.unsupported(UnsupportedLayout::HolePcluster))
            }
            LclusterType::Head(kind) => Ok(Lcluster::Head {
                kind,
                offset: entry.u16(FULL_CLUSTER_OFFSET)?,
                address: Address::Stored(entry.u32(FULL_BLKADDR)?),
            }),
            LclusterType::NonHead => Ok(Lcluster::NonHead {
                block_count: block_count_of(entry.u16(FULL_DELTA0)?),
            }),
        }
    }

    fn group_cluster(&self, at: u64, entry: u64) -> Result<Lcluster, FsReadError> {
        let group = self.entries.read(at, GROUP_LEN)?;
        let bits = group.u16(GROUP_ENTRY_LEN * group.size(entry)?)?;
        let address = Address::Shared {
            region: at,
            base: group.u32(GROUP_BASE)?,
        };
        Ok(Lcluster::of_compact_entry(bits, address))
    }

    fn pack_cluster(&self, at: u64, entry: u64) -> Result<Lcluster, FsReadError> {
        let pack = self.entries.read(at, PACK_LEN)?;
        let first_bit = PACK_ENTRY_BITS * pack.size(entry)?;
        let shifted = pack.u32(first_bit / 8)? >> (first_bit % 8);
        let [low, high, ..] = shifted.to_le_bytes();
        let bits = u16::from_le_bytes([low, high & PACK_ENTRY_HIGH_MASK]);
        let address = Address::Shared {
            region: at,
            base: pack.u32(PACK_BASE)?,
        };
        Ok(Lcluster::of_compact_entry(bits, address))
    }
}

/// The offset right after the last entry of the index of a compressed file of `size` bytes.
pub(super) fn index_end(file: &CompressedFile, size: u64) -> Result<u64, FsReadError> {
    ClusterIndex::open(file, &MapHeader::read(file)?, size)?.end()
}

pub(super) struct Extent {
    pub(super) start: u64,
    pub(super) coding: Coding,
    pub(super) blkaddr: u32,
    pub(super) blocks: u32,
}

struct Region {
    at: u64,
    heads: u32,
}

pub(super) struct Extents {
    index: ClusterIndex,
    size: u64,
    upcoming: Option<Extent>,
    cluster_size: u64,
    blocks_per_cluster: u32,
    algorithms: Algorithms,
    big: bool,
    next_cluster: u64,
    next_blkaddr: Option<u32>,
    started: bool,
    region: Option<Region>,
}

impl Extents {
    pub(super) fn open(file: &CompressedFile, size: u64) -> Result<Self, FsReadError> {
        let header = MapHeader::read(file)?;
        let index = ClusterIndex::open(file, &header, size)?;
        let mut extents = Self {
            index,
            size,
            upcoming: None,
            cluster_size: header.cluster_size(),
            blocks_per_cluster: header.blocks_per_cluster,
            algorithms: header.algorithms,
            big: header.advise & ADVISE_BIG_PCLUSTER != 0,
            next_cluster: 0,
            next_blkaddr: None,
            started: false,
            region: None,
        };
        extents.upcoming = extents.next_head()?;
        Ok(extents)
    }

    pub(super) fn next_with_len(&mut self) -> Result<Option<(Extent, u64)>, FsReadError> {
        let Some(extent) = self.upcoming.take() else {
            return Ok(None);
        };
        self.upcoming = self.next_head()?;
        let end = self
            .upcoming
            .as_ref()
            .map_or(self.size, |following| following.start);
        let len = end
            .checked_sub(extent.start)
            .ok_or_else(|| self.index.image.corrupt(Corruption::PclustersNotInOrder))?;
        Ok(Some((extent, len)))
    }

    fn next_head(&mut self) -> Result<Option<Extent>, FsReadError> {
        while self.next_cluster < self.index.count {
            let number = self.next_cluster;
            self.next_cluster += 1;
            if let Lcluster::Head {
                kind,
                offset,
                address,
            } = self.index.cluster(number)?
            {
                return self.extent(number, kind, offset, address).map(Some);
            }
        }
        Ok(None)
    }

    fn extent(
        &mut self,
        number: u64,
        kind: HeadKind,
        offset: u16,
        address: Address,
    ) -> Result<Extent, FsReadError> {
        let blocks = self.block_count(number)?;
        let blkaddr = self.blkaddr(address)?;
        if self.big {
            self.next_blkaddr = Some(
                blkaddr
                    .checked_add(blocks)
                    .ok_or_else(|| self.index.image.corrupt(Corruption::OffsetOverflows))?,
            );
        }
        let start = if self.started {
            number
                .checked_mul(self.cluster_size)
                .and_then(|cluster_start| cluster_start.checked_add(u64::from(offset)))
                .ok_or_else(|| self.index.image.corrupt(Corruption::OffsetOverflows))?
        } else {
            0
        };
        self.started = true;
        Ok(Extent {
            start,
            coding: self.algorithms.coding(kind),
            blkaddr,
            blocks,
        })
    }

    fn block_count(&self, number: u64) -> Result<u32, FsReadError> {
        let next = number + 1;
        if !self.big || next >= self.index.count {
            return Ok(1);
        }
        match self.index.cluster(next)? {
            Lcluster::NonHead {
                block_count: Some(0),
            } => Err(self
                .index
                .image
                .unsupported(UnsupportedLayout::HolePcluster)),
            Lcluster::NonHead {
                block_count: Some(count),
            } => Ok(u32::from(count)),
            Lcluster::Head { .. } | Lcluster::NonHead { block_count: None } => {
                Ok(self.blocks_per_cluster)
            }
        }
    }

    fn blkaddr(&mut self, address: Address) -> Result<u32, FsReadError> {
        match address {
            Address::Stored(blkaddr) => Ok(blkaddr),
            Address::Shared { base, .. } if self.big => Ok(self.next_blkaddr.unwrap_or(base)),
            Address::Shared { region, base } => self.blkaddr_in_region(region, base),
        }
    }

    fn blkaddr_in_region(&mut self, region: u64, base: u32) -> Result<u32, FsReadError> {
        let before = match &self.region {
            Some(last) if last.at == region => last.heads,
            _ => 0,
        };
        self.region = Some(Region {
            at: region,
            heads: before + 1,
        });
        base.checked_add(1)
            .and_then(|blkaddr| blkaddr.checked_add(before))
            .ok_or_else(|| self.index.image.corrupt(Corruption::OffsetOverflows))
    }
}
