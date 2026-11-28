// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::error::Error;
use std::fmt;
use std::io;

use byte_io::to_len;
use crc::{CRC_64_XZ, Crc};
use sha256::Sha256Digest;

use crate::container::{Check, FOOTER_MAGIC, INDEX_INDICATOR, STREAM_MAGIC};
use crate::read::block_header::BlockHeader;
use crate::read::input::Input;

mod block_header;
mod input;

const CRC64: Crc<u64> = Crc::<u64>::new(&CRC_64_XZ);

/// A part of an xz stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamPart {
    /// The magic bytes, the stream flags and their CRC32 at the start.
    StreamHeader,
    /// The header of a block, with its sizes and filters.
    BlockHeader,
    /// The compressed data of a block, its padding and its check.
    Block,
    /// The list of the sizes of the blocks.
    Index,
    /// The size of the index, the stream flags and the magic bytes at the end.
    StreamFooter,
}

/// Why bytes are not an xz stream that decompresses to at most a given length.
#[derive(Debug)]
pub enum DecompressError {
    /// The bytes end inside `part`.
    EndsEarly {
        /// The part in which the bytes end.
        part: StreamPart,
    },
    /// A field of `part` has a value not allowed by the xz format, or a size or CRC32 that
    /// differs from the bytes it describes.
    Invalid {
        /// The part with the field.
        part: StreamPart,
    },
    /// The stream checks its blocks with a check other than none, CRC32, CRC64 and SHA-256.
    UnsupportedCheck {
        /// The ID of the check.
        id: u8,
    },
    /// A block uses filters other than LZMA2, alone or after one branch/call/jump filter.
    UnsupportedFilters,
    /// The compressed data of a block cannot be decoded.
    Decode(io::Error),
    /// The check of a block differs from the bytes decompressed from the block.
    CheckDiffers,
    /// The stream decompresses to more than `longest` bytes.
    Longer {
        /// The largest number of bytes asked for.
        longest: u64,
    },
    /// Bytes follow the end of the stream.
    TrailingBytes,
}

impl fmt::Display for DecompressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EndsEarly { part } => write!(f, "the xz stream ends inside its {part}"),
            Self::Invalid { part } => write!(f, "the {part} of the xz stream is invalid"),
            Self::UnsupportedCheck { id } => {
                write!(
                    f,
                    "the xz stream checks its blocks with check {id:#04x}, which has no reader"
                )
            }
            Self::UnsupportedFilters => f.write_str(
                "a block of the xz stream uses filters other than LZMA2, alone or after one \
                 branch/call/jump filter",
            ),
            Self::Decode(_) => f.write_str("a block of the xz stream cannot be decoded"),
            Self::CheckDiffers => {
                f.write_str("the check of a block of the xz stream differs from its bytes")
            }
            Self::Longer { longest } => {
                write!(f, "the xz stream decompresses to more than {longest} bytes")
            }
            Self::TrailingBytes => f.write_str("bytes follow the end of the xz stream"),
        }
    }
}

impl Error for DecompressError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Decode(source) => Some(source),
            Self::EndsEarly { .. }
            | Self::Invalid { .. }
            | Self::UnsupportedCheck { .. }
            | Self::UnsupportedFilters
            | Self::CheckDiffers
            | Self::Longer { .. }
            | Self::TrailingBytes => None,
        }
    }
}

impl fmt::Display for StreamPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::StreamHeader => "stream header",
            Self::BlockHeader => "block header",
            Self::Block => "block",
            Self::Index => "index",
            Self::StreamFooter => "stream footer",
        })
    }
}

/// The bytes of `stream`, one xz stream with nothing after it, whose blocks are LZMA2 alone or
/// after one branch/call/jump filter and are checked with none, CRC32, CRC64 or SHA-256.
///
/// # Errors
///
/// Fails when `stream` is not such a stream, when a block differs from its check, or when the
/// stream decompresses to more than `longest` bytes.
pub fn decompress(stream: &[u8], longest: u64) -> Result<Vec<u8>, DecompressError> {
    let mut input = Input {
        bytes: stream,
        at: 0,
    };
    let flags = read_stream_header(&mut input)?;
    let check = Check::of_id(flags[1]).ok_or(DecompressError::UnsupportedCheck { id: flags[1] })?;
    let mut out = Vec::new();
    let mut records = Vec::new();
    while input.peek(StreamPart::BlockHeader)? != INDEX_INDICATOR {
        records.push(read_block(&mut input, check, longest, &mut out)?);
    }
    let index_len = read_index(&mut input, &records)?;
    read_stream_footer(&mut input, flags, index_len)?;
    if input.at != stream.len() {
        return Err(DecompressError::TrailingBytes);
    }
    Ok(out)
}

fn read_stream_header(input: &mut Input<'_>) -> Result<[u8; 2], DecompressError> {
    let part = StreamPart::StreamHeader;
    let magic = input.array::<6>(part)?;
    let flags = input.array::<2>(part)?;
    let crc = input.u32_le(part)?;
    let valid = magic == STREAM_MAGIC
        && flags[0] == 0
        && flags[1] & 0xF0 == 0
        && crc32fast::hash(&flags) == crc;
    valid
        .then_some(flags)
        .ok_or(DecompressError::Invalid { part })
}

/// The sizes of a block listed by the index (section 4.3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Record {
    unpadded_size: u64,
    uncompressed_size: u64,
}

fn read_block(
    input: &mut Input<'_>,
    check: Check,
    longest: u64,
    out: &mut Vec<u8>,
) -> Result<Record, DecompressError> {
    let start = input.at;
    let header = BlockHeader::read(input)?;
    let header_len = input.at - start;
    let out_start = out.len();
    let compressed_len = header.decode(input.rest(), longest, out)?;
    input.at += compressed_len;
    let uncompressed_size = to_len(out.len() - out_start);
    let sizes_match = header
        .compressed_size
        .is_none_or(|size| size == to_len(compressed_len))
        && header
            .uncompressed_size
            .is_none_or(|size| size == uncompressed_size);
    if !sizes_match {
        return Err(DecompressError::Invalid {
            part: StreamPart::Block,
        });
    }
    input.skip_padding_from(start, StreamPart::Block)?;
    let stored = input.take(check.len(), StreamPart::Block)?;
    if check.value_of(&out[out_start..]) != stored {
        return Err(DecompressError::CheckDiffers);
    }
    Ok(Record {
        unpadded_size: to_len(header_len + compressed_len + check.len()),
        uncompressed_size,
    })
}

impl Check {
    fn value_of(self, bytes: &[u8]) -> Vec<u8> {
        match self {
            Self::None => Vec::new(),
            Self::Crc32 => crc32fast::hash(bytes).to_le_bytes().to_vec(),
            Self::Crc64 => CRC64.checksum(bytes).to_le_bytes().to_vec(),
            Self::Sha256 => Sha256Digest::of(bytes).as_bytes().to_vec(),
        }
    }
}

fn read_index(input: &mut Input<'_>, records: &[Record]) -> Result<usize, DecompressError> {
    let part = StreamPart::Index;
    let start = input.at;
    let _indicator: u8 = input.byte(part)?;
    if input.varint(part)? != to_len(records.len()) {
        return Err(DecompressError::Invalid { part });
    }
    for record in records {
        let listed = Record {
            unpadded_size: input.varint(part)?,
            uncompressed_size: input.varint(part)?,
        };
        if listed != *record {
            return Err(DecompressError::Invalid { part });
        }
    }
    input.skip_padding_from(start, part)?;
    let covered = &input.bytes[start..input.at];
    if crc32fast::hash(covered) != input.u32_le(part)? {
        return Err(DecompressError::Invalid { part });
    }
    Ok(input.at - start)
}

fn read_stream_footer(
    input: &mut Input<'_>,
    flags: [u8; 2],
    index_len: usize,
) -> Result<(), DecompressError> {
    let part = StreamPart::StreamFooter;
    let crc = input.u32_le(part)?;
    let covered = input.array::<6>(part)?;
    let magic = input.array::<2>(part)?;
    let [size @ .., flag_0, flag_1] = covered;
    let index_len_listed = (u64::from(u32::from_le_bytes(size)) + 1) * 4;
    let valid = crc32fast::hash(&covered) == crc
        && index_len_listed == to_len(index_len)
        && [flag_0, flag_1] == flags
        && magic == FOOTER_MAGIC;
    valid.then_some(()).ok_or(DecompressError::Invalid { part })
}
