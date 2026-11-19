// SPDX-License-Identifier: GPL-3.0-only

#![forbid(unsafe_code)]

mod body;
mod checked_body;
mod compare;
mod cursor;
mod digest;
mod error;
mod le;
mod scratch;
mod source;
#[cfg(feature = "testing")]
pub mod testing;
mod transfer;

pub use body::{Body, BodyReader, SourceBody, VecBody};
pub use checked_body::{CheckedBody, RunningChecksum};
pub use compare::{ComparisonBuffers, first_difference};
pub use cursor::SourceCursor;
pub use digest::Digest;
pub use error::{CopyError, SourceError, TransferFault};
pub use le::{u16_le, u32_le};
pub use scratch::Scratch;
pub use source::{
    ByteSource, MemorySource, READ_PIECE_LEN, SliceSource, clamp_len, to_index, to_len,
};
pub use transfer::{BodyPass, copy_body, count_delivered, read_all, visit_pieces};
