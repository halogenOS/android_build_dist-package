// SPDX-License-Identifier: GPL-3.0-only

use byte_io::to_len;
use fs_read::testing::bytes::{incompressible, put_u16, put_u32};
use fs_read::testing::erofs_compressed::{
    BLOCK_COUNT_FLAG, CompressedImage, Extent, FULL_BLKADDR, FULL_CLUSTER_OFFSET, FULL_DELTA0,
    HEADER_ADVISE, HEADER_CLUSTER_BITS, Head, IndexKind, Stored, lz4_repeating,
};
use fs_read::testing::erofs_image::BLOCK;
use fs_read::{Corruption, PclusterAlgorithm, UnsupportedLayout};

use super::{corruption_of, file_body, read_file, unsupported_layout_of};

const UNIT: [u8; 8] = [3, 1, 4, 1, 5, 9, 2, 6];
const RUN_LEN: usize = 3000;

fn image_of(head: Head, stored: Stored, size: u64) -> CompressedImage {
    let mut image = CompressedImage::new(size, IndexKind::Full);
    image.stored.push(stored);
    image.extents.push(Extent {
        start: 0,
        head,
        stored: 0,
    });
    image
}

fn lz4_image() -> CompressedImage {
    image_of(
        Head::Head1,
        Stored::lz4(lz4_repeating(&UNIT, RUN_LEN), 1),
        to_len(RUN_LEN),
    )
}

fn set_bits(image: &mut [u8], at: usize, bits: u16) {
    let before = u16::from_le_bytes([image[at], image[at + 1]]);
    put_u16(image, at, before | bits);
}

fn unsupported_layout(image: Vec<u8>) -> UnsupportedLayout {
    unsupported_layout_of(&read_file(image).unwrap_err())
}

fn corruption(image: Vec<u8>) -> Corruption {
    corruption_of(&read_file(image).unwrap_err())
}

const ADVISE_DATA_OUTSIDE_PCLUSTERS: [u16; 3] = [0x0008, 0x0010, 0x0020];
const WHOLE_FILE_FRAGMENT: u8 = 0x80;

#[test]
fn data_outside_the_pclusters_is_unsupported() {
    let image = lz4_image();
    let layout = image.layout();
    for advise in ADVISE_DATA_OUTSIDE_PCLUSTERS {
        let mut bytes = image.build();
        set_bits(&mut bytes, layout.header_at + HEADER_ADVISE, advise);
        assert_eq!(
            unsupported_layout(bytes),
            UnsupportedLayout::PclusterTailPacking
        );
    }
    let mut bytes = image.build();
    bytes[layout.header_at + HEADER_CLUSTER_BITS] |= WHOLE_FILE_FRAGMENT;
    assert_eq!(
        unsupported_layout(bytes),
        UnsupportedLayout::PclusterTailPacking
    );
}

#[test]
fn a_compact_index_with_logical_clusters_above_4_kib_is_unsupported() {
    let mut image = lz4_image();
    image.index = IndexKind::Compact;
    image.cluster_bits_above_block = 1;
    assert_eq!(
        unsupported_layout(image.build()),
        UnsupportedLayout::CompactIndexShape
    );
}

#[test]
fn a_compact_index_without_two_byte_packing_is_unsupported() {
    let mut image = lz4_image();
    image.index = IndexKind::Compact;
    let layout = image.layout();
    let mut bytes = image.build();
    put_u16(&mut bytes, layout.header_at + HEADER_ADVISE, 0);
    assert_eq!(
        unsupported_layout(bytes),
        UnsupportedLayout::CompactIndexShape
    );
}

const FULL_HOLE: u16 = 1 << 14;

#[test]
fn a_hole_of_the_full_index_is_unsupported() {
    let image = lz4_image();
    let mut bytes = image.build();
    set_bits(&mut bytes, image.layout().full_entry_at(0), FULL_HOLE);
    assert_eq!(unsupported_layout(bytes), UnsupportedLayout::HolePcluster);
}

#[test]
fn a_big_pcluster_of_no_blocks_is_unsupported() {
    let mut image = image_of(
        Head::Head1,
        Stored::lz4(lz4_repeating(&UNIT, 2 * BLOCK), 2),
        to_len(2 * BLOCK),
    );
    image.big_pclusters = true;
    let mut bytes = image.build();
    put_u16(
        &mut bytes,
        image.layout().full_entry_at(1) + FULL_DELTA0,
        BLOCK_COUNT_FLAG,
    );
    assert_eq!(unsupported_layout(bytes), UnsupportedLayout::HolePcluster);
}

#[test]
fn a_pcluster_compressed_with_another_algorithm_than_lz4_is_unsupported() {
    let algorithms: [(u8, PclusterAlgorithm); 4] = [
        (1, PclusterAlgorithm::Lzma),
        (2, PclusterAlgorithm::Deflate),
        (3, PclusterAlgorithm::Zstandard),
        (9, PclusterAlgorithm::Other { id: 9 }),
    ];
    for (head, shift) in [(Head::Head1, 0_u32), (Head::Head2, 4)] {
        for (id, algorithm) in algorithms {
            let mut image = image_of(
                head,
                Stored::lz4(lz4_repeating(&UNIT, RUN_LEN), 1),
                to_len(RUN_LEN),
            );
            image.algorithms = id << shift;
            assert_eq!(
                unsupported_layout(image.build()),
                UnsupportedLayout::PclusterAlgorithm { algorithm }
            );
        }
    }
}

#[test]
fn a_file_without_a_head_ends_before_its_size() {
    let image = CompressedImage::new(to_len(RUN_LEN), IndexKind::Full);
    assert_eq!(
        corruption(image.build()),
        Corruption::PclustersEndBeforeFileSize
    );
}

const HEAD_OFFSET: u16 = 5000;

#[test]
fn heads_that_go_back_in_the_file_are_corrupt() {
    let moved = usize::from(HEAD_OFFSET);
    let mut image = CompressedImage::new(to_len(4 * BLOCK), IndexKind::Full);
    image.stored = vec![
        Stored::lz4(lz4_repeating(&UNIT, BLOCK + moved), 1),
        Stored::plain(incompressible(BLOCK, 1), 1),
        Stored::plain(Vec::new(), 1),
        Stored::plain(Vec::new(), 1),
    ];
    image.extents = (0..4)
        .map(|n| Extent {
            start: to_len(n * BLOCK),
            head: if n == 1 { Head::Plain } else { Head::Head1 },
            stored: n,
        })
        .collect();
    let layout = image.layout();
    let mut bytes = image.build();
    for cluster in [1, 2] {
        put_u16(
            &mut bytes,
            layout.full_entry_at(cluster) + FULL_CLUSTER_OFFSET,
            HEAD_OFFSET,
        );
    }
    assert_eq!(corruption(bytes), Corruption::PclustersNotInOrder);
}

#[test]
fn a_pcluster_of_blocks_that_are_all_zero_does_not_decode() {
    let image = lz4_image();
    let mut bytes = image.build();
    let stored_at = image.layout().first_stored_block * BLOCK;
    bytes[stored_at..stored_at + BLOCK].fill(0);
    assert_eq!(corruption(bytes), Corruption::PclusterDoesNotDecode);
}

#[test]
fn a_file_longer_than_its_pcluster_can_decode_to_does_not_decode() {
    let mut image = lz4_image();
    image.size = 300_000;
    assert_eq!(corruption(image.build()), Corruption::PclusterDoesNotDecode);
}

#[test]
fn a_pcluster_that_decodes_to_fewer_bytes_than_its_extent_does_not_decode() {
    let mut image = lz4_image();
    image.size = to_len(RUN_LEN) + 1000;
    assert_eq!(corruption(image.build()), Corruption::PclusterDoesNotDecode);
}

#[test]
fn a_pcluster_that_decodes_to_more_bytes_than_its_extent_does_not_decode() {
    let mut image = lz4_image();
    image.size = to_len(RUN_LEN) - 1000;
    assert_eq!(corruption(image.build()), Corruption::PclusterDoesNotDecode);
}

#[test]
fn an_lz4_stream_with_a_match_before_its_start_does_not_decode() {
    let stream = vec![0x10, 0xaa, 0x05, 0x00];
    let image = image_of(Head::Head1, Stored::lz4(stream, 1), 500);
    assert_eq!(corruption(image.build()), Corruption::PclusterDoesNotDecode);
}

#[test]
fn a_plain_pcluster_shorter_than_its_extent_does_not_decode() {
    let image = image_of(
        Head::Plain,
        Stored::plain(incompressible(BLOCK, 1), 1),
        to_len(BLOCK) + 1000,
    );
    assert_eq!(corruption(image.build()), Corruption::PclusterDoesNotDecode);
}

#[test]
fn a_reader_that_failed_fails_every_later_read() {
    let image = lz4_image();
    let mut bytes = image.build();
    let stored_at = image.layout().first_stored_block * BLOCK;
    bytes[stored_at..stored_at + BLOCK].fill(0);
    let body = file_body(bytes);
    let mut reader = body.open().unwrap();
    let mut buf = [0; 16];

    assert_eq!(
        corruption_of(&reader.read(&mut buf).unwrap_err()),
        Corruption::PclusterDoesNotDecode
    );
    for _ in 0..2 {
        assert_eq!(
            corruption_of(&reader.read(&mut buf).unwrap_err()),
            Corruption::ReadAfterFailure
        );
    }
}

#[test]
fn a_block_address_that_overflows_with_the_blocks_of_its_pcluster_is_corrupt() {
    let mut image = lz4_image();
    image.big_pclusters = true;
    let mut bytes = image.build();
    put_u32(
        &mut bytes,
        image.layout().full_entry_at(0) + FULL_BLKADDR,
        u32::MAX,
    );
    assert_eq!(corruption(bytes), Corruption::OffsetOverflows);
}

#[test]
fn a_pcluster_past_the_end_of_the_image_is_corrupt() {
    let image = lz4_image();
    let mut bytes = image.build();
    put_u32(
        &mut bytes,
        image.layout().full_entry_at(0) + FULL_BLKADDR,
        1000,
    );
    assert_eq!(corruption(bytes), Corruption::StructureReachesPastEnd);
}
