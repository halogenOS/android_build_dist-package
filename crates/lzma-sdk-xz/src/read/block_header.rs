// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::io::Read;

use byte_io::to_len;
use lzma_rust2::Lzma2Reader;
use lzma_rust2::filter::bcj::BcjReader;

use super::input::Input;
use super::{DecompressError, StreamPart};
use crate::container::{FILTER_LZMA2, dict_size_of_prop};

pub(super) struct BlockHeader {
    pub(super) compressed_size: Option<u64>,
    pub(super) uncompressed_size: Option<u64>,
    dict_size: u32,
    bcj: Option<Bcj>,
}

impl BlockHeader {
    const COMPRESSED_SIZE_FLAG: u8 = 0x40;
    const UNCOMPRESSED_SIZE_FLAG: u8 = 0x80;
    const RESERVED_FLAGS: u8 = 0x3C;
    const FILTER_COUNT_FLAGS: u8 = 0x03;

    pub(super) fn read(input: &mut Input<'_>) -> Result<Self, DecompressError> {
        let part = StreamPart::BlockHeader;
        let len = (usize::from(input.peek(part)?) + 1) * 4;
        let (fields, crc) = input
            .take(len, part)?
            .split_last_chunk::<4>()
            .ok_or(DecompressError::Invalid { part })?;
        if crc32fast::hash(fields) != u32::from_le_bytes(*crc) {
            return Err(DecompressError::Invalid { part });
        }
        let mut fields = Input {
            bytes: fields,
            at: 1,
        };
        let flags = fields.byte(part)?;
        if flags & Self::RESERVED_FLAGS != 0 {
            return Err(DecompressError::Invalid { part });
        }
        let size_if = |fields: &mut Input<'_>, flag: u8| {
            (flags & flag != 0).then(|| fields.varint(part)).transpose()
        };
        let compressed_size = size_if(&mut fields, Self::COMPRESSED_SIZE_FLAG)?;
        let uncompressed_size = size_if(&mut fields, Self::UNCOMPRESSED_SIZE_FLAG)?;
        let filters = (0..=(flags & Self::FILTER_COUNT_FLAGS))
            .map(|_| FilterFlags::read(&mut fields))
            .collect::<Result<Vec<_>, _>>()?;
        if fields.rest().iter().any(|&byte| byte != 0) {
            return Err(DecompressError::Invalid { part });
        }
        let (dict_size, bcj) = match filters.as_slice() {
            [lzma2] => (lzma2.dict_size()?, None),
            [bcj, lzma2] => (lzma2.dict_size()?, Some(bcj.bcj()?)),
            _ => return Err(DecompressError::UnsupportedFilters),
        };
        Ok(Self {
            compressed_size,
            uncompressed_size,
            dict_size,
            bcj,
        })
    }

    /// Decodes `data` into `out` and returns the number of bytes of `data` that the compressed
    /// data of the block takes. The dictionary is never larger than the bytes `out` may still
    /// take, so that a stream cannot make the reader reserve more memory than its output needs.
    pub(super) fn decode(
        &self,
        data: &[u8],
        longest: u64,
        out: &mut Vec<u8>,
    ) -> Result<usize, DecompressError> {
        let room = longest - to_len(out.len());
        let allowed = room.saturating_add(1);
        let dict_size =
            u32::try_from(allowed).map_or(self.dict_size, |cap| self.dict_size.min(cap));
        let mut rest = data;
        let lzma2 = Lzma2Reader::new(&mut rest, dict_size, None);
        let _decoded_len: usize = match self.bcj {
            None => lzma2.take(allowed).read_to_end(out),
            Some(bcj) => bcj.reader(lzma2).take(allowed).read_to_end(out),
        }
        .map_err(DecompressError::Decode)?;
        if to_len(out.len()) > longest {
            return Err(DecompressError::Longer { longest });
        }
        Ok(data.len() - rest.len())
    }
}

/// The ID and properties of a filter in a block header (section 3.1.5).
struct FilterFlags<'a> {
    id: u64,
    properties: &'a [u8],
}

impl<'a> FilterFlags<'a> {
    fn read(fields: &mut Input<'a>) -> Result<Self, DecompressError> {
        let part = StreamPart::BlockHeader;
        let id = fields.varint(part)?;
        let len =
            usize::try_from(fields.varint(part)?).map_err(|_| DecompressError::Invalid { part })?;
        Ok(Self {
            id,
            properties: fields.take(len, part)?,
        })
    }

    fn dict_size(&self) -> Result<u32, DecompressError> {
        if self.id != u64::from(FILTER_LZMA2) {
            return Err(DecompressError::UnsupportedFilters);
        }
        match self.properties {
            [prop] if prop & 0xC0 == 0 => dict_size_of_prop(*prop),
            _ => None,
        }
        .ok_or(DecompressError::Invalid {
            part: StreamPart::BlockHeader,
        })
    }

    fn bcj(&self) -> Result<Bcj, DecompressError> {
        let filter = BcjFilter::of_id(self.id).ok_or(DecompressError::UnsupportedFilters)?;
        let start = match *self.properties {
            [] => Some(0),
            [b0, b1, b2, b3] => Some(u32::from_le_bytes([b0, b1, b2, b3]))
                .filter(|start| start.is_multiple_of(filter.alignment()))
                .and_then(|start| usize::try_from(start).ok()),
            _ => None,
        };
        start
            .map(|start| Bcj { filter, start })
            .ok_or(DecompressError::Invalid {
                part: StreamPart::BlockHeader,
            })
    }
}

/// A branch/call/jump filter with its start offset (section 5.3.2).
#[derive(Clone, Copy)]
struct Bcj {
    filter: BcjFilter,
    start: usize,
}

impl Bcj {
    fn reader<R: Read>(self, inner: R) -> BcjReader<R> {
        match self.filter {
            BcjFilter::X86 => BcjReader::new_x86(inner, self.start),
            BcjFilter::PowerPc => BcjReader::new_ppc(inner, self.start),
            BcjFilter::Ia64 => BcjReader::new_ia64(inner, self.start),
            BcjFilter::Arm => BcjReader::new_arm(inner, self.start),
            BcjFilter::ArmThumb => BcjReader::new_arm_thumb(inner, self.start),
            BcjFilter::Sparc => BcjReader::new_sparc(inner, self.start),
            BcjFilter::Arm64 => BcjReader::new_arm64(inner, self.start),
            BcjFilter::RiscV => BcjReader::new_riscv(inner, self.start),
        }
    }
}

#[derive(Clone, Copy)]
enum BcjFilter {
    X86,
    PowerPc,
    Ia64,
    Arm,
    ArmThumb,
    Sparc,
    Arm64,
    RiscV,
}

impl BcjFilter {
    const ALL: [Self; 8] = [
        Self::X86,
        Self::PowerPc,
        Self::Ia64,
        Self::Arm,
        Self::ArmThumb,
        Self::Sparc,
        Self::Arm64,
        Self::RiscV,
    ];

    fn id(self) -> u64 {
        match self {
            Self::X86 => 0x04,
            Self::PowerPc => 0x05,
            Self::Ia64 => 0x06,
            Self::Arm => 0x07,
            Self::ArmThumb => 0x08,
            Self::Sparc => 0x09,
            Self::Arm64 => 0x0A,
            Self::RiscV => 0x0B,
        }
    }

    fn alignment(self) -> u32 {
        match self {
            Self::X86 => 1,
            Self::ArmThumb | Self::RiscV => 2,
            Self::PowerPc | Self::Arm | Self::Sparc | Self::Arm64 => 4,
            Self::Ia64 => 16,
        }
    }

    fn of_id(id: u64) -> Option<Self> {
        Self::ALL.into_iter().find(|filter| filter.id() == id)
    }
}
