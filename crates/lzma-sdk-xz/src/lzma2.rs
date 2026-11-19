// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use byte_io::usize_from_u32;

use crate::encoder::LzmaEncoder;
use crate::model::{LC, LP, PB};

const PACK_SIZE_MAX: u32 = 1 << 16;
const UNPACK_SIZE_MAX: u32 = 1 << 21;
const CHUNK_SIZE_COMPRESSED_MAX: usize = (1 << 16) + 16;
const COPY_CHUNK_SIZE: usize = 1 << 16;
const CONTROL_LZMA: u8 = 1 << 7;
const CONTROL_COPY_RESET_DIC: u8 = 1;
const CONTROL_COPY_NO_RESET: u8 = 2;
const CONTROL_EOF: u8 = 0;
const PROPS_BYTE: u8 = (PB * 5 + LP) * 9 + LC;

#[derive(Clone, Copy)]
enum Reset {
    Nothing,
    State,
    StateAndProps,
    Dictionary,
}

impl Reset {
    /// The value of the reset in bits 5 and 6 of the control byte of an LZMA chunk.
    const fn bits(self) -> u8 {
        match self {
            Self::Nothing => 0,
            Self::State => 1,
            Self::StateAndProps => 2,
            Self::Dictionary => 3,
        }
    }
}

pub(crate) fn encode(input: &[u8], dict_size: u32) -> Vec<u8> {
    let mut encoder = LzmaEncoder::new(input, dict_size);
    let mut out = Vec::new();
    let mut src_pos = 0;
    let mut need_init_state = true;
    let mut need_init_prop = true;
    loop {
        let header_len = 5 + usize::from(need_init_prop);
        encoder.save_state();
        let chunk = encoder.code_chunk(
            need_init_state,
            CHUNK_SIZE_COMPRESSED_MAX - header_len,
            PACK_SIZE_MAX,
            UNPACK_SIZE_MAX,
        );
        let unpacked_len = usize_from_u32(chunk.unpacked_len);
        if unpacked_len == 0 {
            break;
        }
        let stored = chunk.overflowed
            || chunk.packed.len() + 2 >= unpacked_len
            || chunk.packed.len() > usize_from_u32(PACK_SIZE_MAX);
        if stored {
            let end = encoder.coded_end();
            for piece in input[end - unpacked_len..end].chunks(COPY_CHUNK_SIZE) {
                out.push(if src_pos == 0 {
                    CONTROL_COPY_RESET_DIC
                } else {
                    CONTROL_COPY_NO_RESET
                });
                out.extend_from_slice(&size_minus_one(piece.len()).to_be_bytes()[2..]);
                out.extend_from_slice(piece);
                src_pos += piece.len();
            }
            encoder.restore_state();
            continue;
        }
        let reset = match (src_pos, need_init_state, need_init_prop) {
            (0, ..) => Reset::Dictionary,
            (_, true, true) => Reset::StateAndProps,
            (_, true, false) => Reset::State,
            (_, false, _) => Reset::Nothing,
        };
        let [_, unpacked_high, unpacked_mid, unpacked_low] =
            size_minus_one(unpacked_len).to_be_bytes();
        let [.., packed_high, packed_low] = size_minus_one(chunk.packed.len()).to_be_bytes();
        out.extend_from_slice(&[
            CONTROL_LZMA | (reset.bits() << 5) | (unpacked_high & 0x1F),
            unpacked_mid,
            unpacked_low,
            packed_high,
            packed_low,
        ]);
        if need_init_prop {
            out.push(PROPS_BYTE);
        }
        need_init_prop = false;
        need_init_state = false;
        out.extend_from_slice(&chunk.packed);
        src_pos += unpacked_len;
    }
    out.push(CONTROL_EOF);
    out
}

fn size_minus_one(len: usize) -> u32 {
    u32::try_from(len - 1).expect("a chunk is below 4 GiB")
}
