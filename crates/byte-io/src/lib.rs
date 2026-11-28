// SPDX-License-Identifier: GPL-3.0-only

//! Bytes read by offset from files, memory and downloads, and bodies read once from start to end,
//! with checks that every read delivers its declared length.

#![forbid(unsafe_code)]

mod body;
mod compare;
mod cursor;
mod digest;
mod error;
mod le;
mod range_set;
mod scratch;
mod source;
/// Sources for tests that record their reads or fail the reads of a range.
#[cfg(feature = "testing")]
pub mod testing;
mod transfer;
mod widen;

pub use body::{Body, BodyReader, SourceBody, VecBody};
pub use compare::{ComparisonBuffers, first_difference};
pub use cursor::SourceCursor;
pub use digest::Digest;
pub use error::{CopyError, SourceError, TransferFault};
pub use le::{u16_le, u32_le};
pub use range_set::RangeSet;
pub use scratch::Scratch;
pub use source::{ByteSource, MemorySource, READ_PIECE_LEN, SliceSource, clamp_len, index_within};
pub use transfer::{BodyPass, copy_body, count_delivered, read_all, visit_pieces};
pub use widen::{to_len, u32_from_u16, u64_from_u32, usize_from_u16, usize_from_u32};
