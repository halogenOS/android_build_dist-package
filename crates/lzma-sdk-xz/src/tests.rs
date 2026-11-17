// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-or-later

use std::io::Read;

use super::*;

fn sample(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    let mut next = || {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(state >> 33).unwrap()
    };
    let mut bytes = Vec::with_capacity(len + 300);
    while bytes.len() < len {
        let choice = next();
        let byte = u8::try_from((choice >> 8) & 0xFF).unwrap();
        match choice % 4 {
            0 => bytes.extend(std::iter::repeat_n(byte, (choice >> 16) % 300 + 1)),
            1 | 2 if !bytes.is_empty() => {
                let distance = (choice >> 8) % bytes.len().min(300_000) + 1;
                for _ in 0..(choice >> 24) % 60 + 2 {
                    bytes.push(bytes[bytes.len() - distance]);
                }
            }
            _ => {
                for _ in 0..=(choice >> 8) % 16 {
                    bytes.push(u8::try_from(next() & 0xFF).unwrap());
                }
            }
        }
    }
    bytes.truncate(len);
    bytes
}

fn decompress(stream: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let _len = lzma_rust2::XzReader::new(stream, false)
        .read_to_end(&mut out)
        .unwrap();
    out
}

#[test]
fn empty_input_gives_empty_stream() {
    assert_eq!(compress(&[]).unwrap(), Vec::<u8>::new());
}

#[test]
fn streams_decompress_to_their_input() {
    for (len, seed) in [(1, 1), (5, 2), (4096, 3), (70_000, 4), (2 << 20, 5)] {
        let input = sample(len, seed);
        assert_eq!(decompress(&compress(&input).unwrap()), input, "{len} bytes");
    }
}

#[test]
fn zeros_and_noise_decompress_to_their_input() {
    let zeros = vec![0; 3 << 20];
    assert_eq!(decompress(&compress(&zeros).unwrap()), zeros);
    let noise: Vec<u8> = sample(1 << 20, 6)
        .iter()
        .enumerate()
        .map(|(at, byte)| byte ^ u8::try_from((at * 2_654_435_761) >> 24 & 0xFF).unwrap())
        .collect();
    assert_eq!(decompress(&compress(&noise).unwrap()), noise);
}
