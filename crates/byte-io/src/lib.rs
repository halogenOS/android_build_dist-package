// SPDX-License-Identifier: GPL-3.0-only

#![forbid(unsafe_code)]

mod body;
mod checked_body;
mod compare;
mod cursor;
mod digest;
mod error;
mod le;
mod range_set;
mod scratch;
mod source;
#[cfg(feature = "testing")]
pub mod testing;
mod transfer;
mod widen;

pub use body::{Body, BodyReader, SourceBody, VecBody};
pub use checked_body::{CheckedBody, RunningChecksum};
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
