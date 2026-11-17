// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: BSD-2-Clause

use sha256::Sha256Digest;

use super::*;

fn sample(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    let mut next = || {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(state >> 33).unwrap()
    };
    let mut bytes = Vec::with_capacity(len + 64);
    while bytes.len() < len {
        let choice = next();
        let low_byte = u8::try_from((choice >> 8) & 0xFF).unwrap();
        match choice % 4 {
            0 => bytes.extend(std::iter::repeat_n(low_byte, (choice >> 16) % 40 + 1)),
            1 => {
                let second = u8::try_from((choice >> 16) & 0xFF).unwrap();
                for _ in 0..=(choice >> 24) % 20 {
                    bytes.extend([low_byte, second]);
                }
            }
            2 if !bytes.is_empty() => {
                let distance = (choice >> 8) % bytes.len().min(70_000) + 1;
                for _ in 0..(choice >> 24) % 30 + 4 {
                    bytes.push(bytes[bytes.len() - distance]);
                }
            }
            _ => {
                for _ in 0..=(choice >> 8) % 8 {
                    bytes.push(u8::try_from(next() & 0xFF).unwrap());
                }
            }
        }
    }
    bytes.truncate(len);
    bytes
}

#[test]
fn a_block_decodes_to_the_bytes_it_says_it_holds() {
    for (len, capacity) in [
        (0, 1),
        (12, 4096),
        (13, 4096),
        (5000, 4096),
        (70_000, 1 << 20),
    ] {
        let input = sample(len, 7);
        let block = compress_level_9_to_fit(&input, capacity).unwrap();
        assert!(block.bytes.len() <= capacity, "{len} {capacity}");
        let decoded = lz4_flex::block::decompress(&block.bytes, block.consumed).unwrap();
        assert_eq!(decoded, input[..block.consumed], "{len} {capacity}");
    }
}

#[derive(Debug)]
enum Input {
    Sample { len: usize, seed: u64 },
    Zeros { len: usize },
}

impl Input {
    fn bytes(&self) -> Vec<u8> {
        match *self {
            Self::Sample { len, seed } => sample(len, seed),
            Self::Zeros { len } => vec![0; len],
        }
    }
}

#[test]
fn blocks_have_the_bytes_that_lz4_writes() {
    let sample = |len, seed| Input::Sample { len, seed };
    let cases = [
        (
            sample(0, 1),
            1,
            0,
            "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
        ),
        (
            sample(12, 2),
            4096,
            12,
            "ed6b2598a0c9bf2399d8bc0f2cb9beca6d841c1d22a94bcbac11e71a8f492d21",
        ),
        (
            sample(13, 3),
            4096,
            13,
            "ce03c73c512b11e3ba650d5909107b9f652cad1956c6687fb478681109c29a13",
        ),
        (
            sample(100, 4),
            16,
            30,
            "fdc333abe667e5a9962ea75bca1e4af2579e0b7a52bf5a6efd92baa35df96327",
        ),
        (
            sample(5000, 5),
            4096,
            5000,
            "a3fb1a576f9272bc2b44306c0c0e9b831471aa12b5dffe7337d76d246f66372a",
        ),
        (
            sample(20_000, 6),
            4096,
            14_465,
            "6d1c3c135006cbd1a4e7b712bae7b09771f4cdcebfa5ebfaea29f65e5760706a",
        ),
        (
            sample(70_000, 7),
            1 << 20,
            70_000,
            "ff81427e64a5c07855ad14514f4bc78599290045e4c87cbed316e8bde35d22ba",
        ),
        (
            sample(300_000, 8),
            4096,
            14_593,
            "9c56ae4f0d2fb75282172fa4d38f02351a9274e70dc933a03f7b592fc0beb7eb",
        ),
        (
            sample(300_000, 9),
            1 << 20,
            300_000,
            "c05ff33b107d194f5fbd7f2f77872f364fbbb2c3c450d16f2d3debc658f05175",
        ),
        (
            sample(100_000, 11),
            100,
            274,
            "530db5891fa4569410526242f6beba75f6f242f1a1dbc58e822cb1d282d0b6b9",
        ),
        (
            Input::Zeros { len: 1 << 20 },
            4096,
            1_041_954,
            "d0b9ddecb136e7dc34f31c68fa3d6fe6494c1be7b2b7a699e373bf7799dd48a9",
        ),
        (
            Input::Zeros { len: 200_000 },
            1 << 20,
            200_000,
            "cee35124659b75ee2fa4b53b45167d6f84c45072bc8acff56be4911f5230cffb",
        ),
    ];
    for (input, capacity, consumed, digest) in cases {
        let block = compress_level_9_to_fit(&input.bytes(), capacity).unwrap();
        assert_eq!(
            (block.consumed, Sha256Digest::of(&block.bytes).to_string()),
            (consumed, digest.to_owned()),
            "{input:?} into {capacity}"
        );
    }
}

#[test]
fn a_block_of_no_bytes_holds_nothing() {
    assert_eq!(
        compress_level_9_to_fit(b"bytes", 0),
        Err(CompressError::NoCapacity)
    );
}
